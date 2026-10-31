using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Host.M365;

/// <summary>Closed list of applications a What If scenario may target; arbitrary application IDs are not accepted.</summary>
public enum WhatIfApplication
{
    ExchangeOnline,
    SharePointOnline,
    AzureManagement,
}

/// <summary>Closed list of client app types a What If scenario may simulate.</summary>
public enum WhatIfClientApp
{
    Browser,
    MobileAppsAndDesktopClients,
    ExchangeActiveSync,
    Other,
}

/// <summary>
/// One simulated interactive sign-in of one known user. Only typed values reach the request; there is no free-form body,
/// path, IP address or country, so the call cannot grow into an arbitrary POST.
/// </summary>
public sealed record WhatIfScenario(Guid UserId, WhatIfApplication Application, WhatIfClientApp ClientApp);

/// <summary>A policy the simulation says would apply. Names and conditions are deliberately not kept.</summary>
public sealed record WhatIfPolicy(Guid PolicyId, string State, string AnalysisReason, bool RequiresMfa, bool Blocks);

/// <summary>Applying policies of a simulated sign-in; Complete=false means the answer must not prove a gap or its absence.</summary>
public sealed record WhatIfOutcome(IReadOnlyList<WhatIfPolicy> Policies, bool Complete);

public sealed partial class GraphClient
{
    private const string WhatIfPath = "v1.0/identity/conditionalAccess/evaluate";

    /// <summary>
    /// Conditional Access What If for one typed scenario (Policy.Read.All, already part of the base grants). Simulation is
    /// evidence of a different kind than the policy inventory: it does not replace policy reads or real sign-in events.
    /// </summary>
    public async Task<WhatIfOutcome> EvaluateConditionalAccessAsync(Guid tenant, WhatIfScenario scenario, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scenario);
        if (scenario.UserId == Guid.Empty || !Enum.IsDefined(scenario.Application) || !Enum.IsDefined(scenario.ClientApp))
        {
            throw new ArgumentException("A known user, application and client app type are required.", nameof(scenario));
        }
        var request = new JsonObject
        {
            ["signInIdentity"] = new JsonObject
            {
                ["@odata.type"] = "#microsoft.graph.userSignIn",
                ["userId"] = scenario.UserId.ToString("D", CultureInfo.InvariantCulture),
            },
            ["signInContext"] = new JsonObject
            {
                ["@odata.type"] = "#microsoft.graph.applicationContext",
                ["includeApplications"] = new JsonArray(JsonValue.Create(ApplicationId(scenario.Application))),
            },
            ["signInConditions"] = new JsonObject { ["clientAppType"] = ClientAppType(scenario.ClientApp) },
            ["appliedPoliciesOnly"] = true,
        };
        var body = await SendAsync(tenant, HttpMethod.Post, Absolute(WhatIfPath), request.ToJsonString(),
            GraphLimit.ConditionalAccess, 1, ct);
        return ParseWhatIf(body);
    }

    private static string ApplicationId(WhatIfApplication application) => application switch
    {
        WhatIfApplication.ExchangeOnline => "00000002-0000-0ff1-ce00-000000000000",
        WhatIfApplication.SharePointOnline => "00000003-0000-0ff1-ce00-000000000000",
        _ => "797f4846-ba00-4fd7-ba43-dac1f8f63013",
    };

    private static string ClientAppType(WhatIfClientApp client) => client switch
    {
        WhatIfClientApp.Browser => "browser",
        WhatIfClientApp.MobileAppsAndDesktopClients => "mobileAppsAndDesktopClients",
        WhatIfClientApp.ExchangeActiveSync => "exchangeActiveSync",
        _ => "other",
    };

    private static WhatIfOutcome ParseWhatIf(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("value", out var value)
            || value.ValueKind != JsonValueKind.Array)
        {
            return new WhatIfOutcome([], false);
        }
        // The answer is not paged; a next link means something was not received.
        var complete = !body.TryGetProperty("@odata.nextLink", out _);
        var policies = new List<WhatIfPolicy>();
        foreach (var item in value.EnumerateArray())
        {
            var policy = ParseWhatIfPolicy(item);
            if (policy is null) { complete = false; continue; }
            if (policy.Value.Applies) { policies.Add(policy.Value.Policy); }
        }
        return new WhatIfOutcome(policies, complete);
    }

    private static (WhatIfPolicy Policy, bool Applies)? ParseWhatIfPolicy(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object
            || !item.TryGetProperty("id", out var id) || !Guid.TryParse(id.ValueKind == JsonValueKind.String ? id.GetString() : null, out var policyId)
            || policyId == Guid.Empty
            || !item.TryGetProperty("state", out var state) || state.ValueKind != JsonValueKind.String
            || state.GetString() is not ("enabled" or "enabledForReportingButNotEnforced" or "disabled")
            || !item.TryGetProperty("policyApplies", out var applies) || applies.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return null;
        }
        var reason = item.TryGetProperty("analysisReasons", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : "notSet";
        if (reason is null || reason.Length is 0 or > 200 || !reason.All(c => char.IsAsciiLetter(c) || c == ',' || c == ' '))
        {
            return null;
        }
        var mfa = false;
        var blocks = false;
        if (item.TryGetProperty("grantControls", out var grant) && grant.ValueKind == JsonValueKind.Object)
        {
            if (grant.TryGetProperty("builtInControls", out var controls))
            {
                if (controls.ValueKind != JsonValueKind.Array) { return null; }
                foreach (var control in controls.EnumerateArray())
                {
                    mfa |= control.ValueKind == JsonValueKind.String && control.GetString() == "mfa";
                    blocks |= control.ValueKind == JsonValueKind.String && control.GetString() == "block";
                }
            }
            if (grant.TryGetProperty("authenticationStrength", out var strength) && strength.ValueKind == JsonValueKind.Object)
            {
                mfa |= strength.TryGetProperty("requirementsSatisfied", out var satisfied)
                       && string.Equals(satisfied.GetString(), "mfa", StringComparison.OrdinalIgnoreCase);
            }
        }
        return (new WhatIfPolicy(policyId, state.GetString()!, reason, mfa, blocks), applies.GetBoolean());
    }
}
