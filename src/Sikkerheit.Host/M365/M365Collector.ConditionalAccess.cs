using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.M365;

public sealed partial class M365Collector
{
    private async Task CollectConditionalAccessAsync(Guid tenantId, CollectorPolicy policy, RunState run, CancellationToken ct)
    {
        if (run.EntraP1 == false)
        {
            run.Modules["conditional_access"] = "license_missing";
            return;
        }
        try
        {
            var pages = await graph.GetAllPagesAsync(tenantId, "v1.0/identity/conditionalAccess/policies",
                GraphLimit.ConditionalAccess, ct);
            var partial = !pages.Complete;
            foreach (var item in pages.Items)
            {
                var summary = await SummarizePolicyAsync(tenantId, item, policy, run, ct);
                if (summary is null)
                {
                    partial = true; // A condition or control outside the closed list is not normalized away.
                    continue;
                }
                if (summary.Value.Mfa is { } mfa)
                {
                    run.MfaPolicies.Add(mfa);
                }
                if (summary.Value.Legacy is { } legacy)
                {
                    run.LegacyPolicies.Add(legacy);
                }
            }
            run.Modules["conditional_access"] = partial ? "partial" : "available";
        }
        catch (GraphException error)
        {
            run.Modules["conditional_access"] = Status(error);
        }
    }

    private async Task<(JsonObject? Mfa, JsonObject? Legacy)?> SummarizePolicyAsync(Guid tenantId, JsonElement item,
        CollectorPolicy policy, RunState run, CancellationToken ct)
    {
        var state = item.GetProperty("state").GetString();
        if (state is not ("enabled" or "enabledForReportingButNotEnforced" or "disabled"))
        {
            return null;
        }
        var conditions = item.GetProperty("conditions");
        var users = conditions.GetProperty("users");
        var applications = conditions.GetProperty("applications");
        var clientAppTypes = conditions.TryGetProperty("clientAppTypes", out var cat) ? Strings(cat) : [];
        var grant = item.TryGetProperty("grantControls", out var g) && g.ValueKind == JsonValueKind.Object ? g : default;
        var builtIn = grant.ValueKind == JsonValueKind.Object && grant.TryGetProperty("builtInControls", out var b) ? Strings(b) : [];
        var strength = grant.ValueKind == JsonValueKind.Object && grant.TryGetProperty("authenticationStrength", out var s)
                       && s.ValueKind == JsonValueKind.Object ? s : default;
        var requiresMfaControl = builtIn.Contains("mfa") || strength.ValueKind == JsonValueKind.Object;
        var blocks = builtIn.Contains("block");
        if (!requiresMfaControl && !blocks)
        {
            return (null, null);
        }

        var conditionKinds = Conditions(conditions);
        if (conditionKinds is null)
        {
            return null;
        }
        var excluded = await ExclusionsAsync(tenantId, users, policy, run, ct);
        var scope = new JsonObject
        {
            ["policyId"] = item.GetProperty("id").GetString(),
            ["state"] = state,
            ["allUsers"] = Strings(users.GetProperty("includeUsers")).Contains("All"),
            ["allApplications"] = Strings(applications.GetProperty("includeApplications")).Contains("All"),
            ["excludedApplications"] = applications.TryGetProperty("excludeApplications", out var ex) ? Strings(ex).Count : 0,
            ["conditions"] = new JsonArray(conditionKinds.Select(c => (JsonNode)c).ToArray()),
            ["excludedUsersOutsidePolicy"] = excluded.Outside,
            ["unresolvedExclusions"] = excluded.Unresolved,
        };
        JsonObject? mfa = null;
        JsonObject? legacy = null;
        if (requiresMfaControl)
        {
            var controls = new List<string>();
            foreach (var control in builtIn)
            {
                var mapped = control switch
                {
                    "mfa" => "mfa",
                    "compliantDevice" => "compliant_device",
                    "domainJoinedDevice" => "domain_joined_device",
                    "approvedApplication" => "approved_application",
                    "compliantApplication" => "compliant_application",
                    "passwordChange" => "password_change",
                    "block" => null,
                    _ => "other",
                };
                if (mapped is not null && !controls.Contains(mapped))
                {
                    controls.Add(mapped);
                }
            }
            if (grant.TryGetProperty("termsOfUse", out var terms) && Strings(terms).Count > 0)
            {
                controls.Add("terms_of_use");
            }
            if (grant.TryGetProperty("customAuthenticationFactors", out var custom) && Strings(custom).Count > 0 && !controls.Contains("other"))
            {
                controls.Add("other");
            }
            bool? strengthMfa = null;
            if (strength.ValueKind == JsonValueKind.Object)
            {
                controls.Add("authentication_strength");
                strengthMfa = strength.TryGetProperty("requirementsSatisfied", out var satisfied)
                              && string.Equals(satisfied.GetString(), "mfa", StringComparison.OrdinalIgnoreCase);
            }
            mfa = new JsonObject
            {
                ["allClientAppTypes"] = clientAppTypes.Count == 0 || clientAppTypes.Contains("all"),
                ["grantOperator"] = grant.TryGetProperty("operator", out var op) && op.GetString() == "AND" ? "AND" : "OR",
                ["grantControls"] = new JsonArray(controls.Select(c => (JsonNode)c).ToArray()),
                ["authStrengthRequiresMfa"] = strengthMfa,
            };
            foreach (var pair in scope)
            {
                mfa[pair.Key] = pair.Value?.DeepClone();
            }
            // Diagnostic facts do not replace Conditional Access evaluation or prove an unprotected sign-in.
            // Report-only and disabled policies do not issue extra membership queries.
            if (state == "enabled")
                mfa["scopeDiagnostics"] = await ScopeDiagnosticsAsync(tenantId, users, policy, run, ct);
        }
        if (blocks && (clientAppTypes.Contains("exchangeActiveSync") || clientAppTypes.Contains("other")))
        {
            legacy = new JsonObject
            {
                ["coversExchangeActiveSync"] = clientAppTypes.Contains("exchangeActiveSync"),
                ["coversOtherClients"] = clientAppTypes.Contains("other"),
            };
            foreach (var pair in scope)
            {
                legacy[pair.Key] = pair.Value?.DeepClone();
            }
        }
        return (mfa, legacy);
    }

    /// <summary>Conditions that narrow a policy; null when a set condition is outside the closed list (F02 → unknown).</summary>
    private static List<string>? Conditions(JsonElement conditions)
    {
        var kinds = new List<string>();
        foreach (var (name, kind) in new[] { ("userRiskLevels", "user_risk"), ("signInRiskLevels", "sign_in_risk"), ("insiderRiskLevels", "insider_risk") })
        {
            switch (RiskLevels(conditions, name))
            {
                case null:
                    return null;
                case true:
                    kinds.Add(kind);
                    break;
            }
        }
        if (conditions.TryGetProperty("locations", out var locations) && locations.ValueKind == JsonValueKind.Object)
        {
            var include = locations.TryGetProperty("includeLocations", out var il) ? Strings(il) : [];
            var exclude = locations.TryGetProperty("excludeLocations", out var el) ? Strings(el) : [];
            if (include.SequenceEqual(["All"]) && exclude.SequenceEqual(["AllTrusted"]))
            {
                kinds.Add("locations_trusted_excluded");
            }
            else if (include.Count > 0 || exclude.Count > 0)
            {
                kinds.Add("locations_other");
            }
        }
        if (conditions.TryGetProperty("platforms", out var platforms) && platforms.ValueKind == JsonValueKind.Object) { kinds.Add("platforms"); }
        if (conditions.TryGetProperty("devices", out var devices) && devices.ValueKind == JsonValueKind.Object) { kinds.Add("devices"); }
        if (conditions.TryGetProperty("authenticationFlows", out var flows) && flows.ValueKind == JsonValueKind.Object) { kinds.Add("authentication_flows"); }
        if (conditions.TryGetProperty("clientApplications", out var apps) && apps.ValueKind == JsonValueKind.Object) { kinds.Add("client_applications"); }
        var known = new HashSet<string>(StringComparer.Ordinal)
        {
            "users", "applications", "clientAppTypes", "userRiskLevels", "signInRiskLevels", "insiderRiskLevels",
            "servicePrincipalRiskLevels", "locations", "platforms", "devices", "authenticationFlows", "clientApplications",
            "times", "deviceStates",
        };
        foreach (var property in conditions.EnumerateObject())
        {
            if (property.Value.ValueKind is JsonValueKind.Null
                || (property.Value.ValueKind == JsonValueKind.Array && property.Value.GetArrayLength() == 0)
                || (property.Value.ValueKind == JsonValueKind.String && RiskLevels(conditions, property.Name) == false))
            {
                continue;
            }
            if (!known.Contains(property.Name) || property.Name is "servicePrincipalRiskLevels" or "times" or "deviceStates")
            {
                return null;
            }
        }
        return kinds;
    }

    private async Task<JsonObject> ScopeDiagnosticsAsync(Guid tenant, JsonElement users, CollectorPolicy policy,
        RunState run, CancellationToken ct)
    {
        var roles = users.TryGetProperty("excludeRoles", out var excluded) ? Strings(excluded)
            .Where(role => policy.PrivilegedRoleTemplateIds.Contains(role.ToLowerInvariant())).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() : [];
        var groups = users.TryGetProperty("includeGroups", out var included) ? Strings(included).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() : [];
        var empty = 0; var unresolved = 0;
        foreach (var text in groups.Take(100))
        {
            if (!Guid.TryParse(text, out var id) || id == Guid.Empty) { unresolved++; continue; }
            if (!run.IncludedGroupEmpty.TryGetValue(id, out var isEmpty))
            {
                if (run.IncludedGroupEmpty.Count >= 100) { unresolved++; continue; }
                isEmpty = null;
                try
                {
                    var members = await graph.GetAllPagesAsync(tenant,
                        $"v1.0/groups/{id}/transitiveMembers?$select=id", GraphLimit.Default, ct, 1);
                    // Empty requires a complete, genuinely empty list. Any unreadable/non-user object is inconclusive.
                    if (members.Complete && members.Items.Count == 0) isEmpty = true;
                    else if (members.Items.Any(m => m.TryGetProperty("@odata.type", out var type)
                        && type.GetString() == "#microsoft.graph.user")) isEmpty = false;
                }
                catch (GraphException) { }
                run.IncludedGroupEmpty[id] = isEmpty;
            }
            if (isEmpty == true) empty++;
            else if (isEmpty is null) unresolved++;
        }
        return new JsonObject
        {
            ["excludedPrivilegedRoleTemplateIds"] = new JsonArray(roles.Select(r => (JsonNode?)JsonValue.Create(r.ToLowerInvariant())).ToArray()),
            ["includedGroupCount"] = groups.Length, ["emptyIncludedGroupCount"] = empty,
            ["unresolvedIncludedGroupCount"] = unresolved + Math.Max(0, groups.Length - 100),
        };
    }

    private async Task<(int Outside, int Unresolved)> ExclusionsAsync(Guid tenantId, JsonElement users, CollectorPolicy policy,
        RunState run, CancellationToken ct)
    {
        var excluded = new HashSet<Guid>();
        var unresolved = 0;
        foreach (var id in users.TryGetProperty("excludeUsers", out var eu) ? Strings(eu) : [])
        {
            if (Guid.TryParse(id, out var user))
            {
                excluded.Add(user);
            }
        }
        foreach (var group in users.TryGetProperty("excludeGroups", out var eg) ? Strings(eg) : [])
        {
            try
            {
                var members = await graph.GetAllPagesAsync(tenantId, $"v1.0/groups/{group}/transitiveMembers?$select=id",
                    GraphLimit.Default, ct);
                if (!members.Complete)
                {
                    unresolved++;
                }
                foreach (var member in members.Items)
                {
                    if (Guid.TryParse(member.GetProperty("id").GetString(), out var user))
                    {
                        excluded.Add(user);
                    }
                }
            }
            catch (GraphException)
            {
                unresolved++;
            }
        }
        foreach (var role in users.TryGetProperty("excludeRoles", out var er) ? Strings(er) : [])
        {
            foreach (var (member, roles) in run.RoleMembers)
            {
                if (roles.Contains(role.ToLowerInvariant()))
                {
                    excluded.Add(member);
                }
            }
        }
        if (users.TryGetProperty("excludeGuestsOrExternalUsers", out var guests) && guests.ValueKind == JsonValueKind.Object)
        {
            // Excluding guests and external users does not matter: M365-001 does not assess them.
        }
        return (excluded.Count(u => !policy.ExcludedUserIds.Contains(u)), unresolved);
    }

}
