using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.Host.Organizations;

/// <summary>
/// One standard for every client (owner decision 2026-11-30, INV-352): the agent collects everything it can, and every check is
/// assessed by the same rules. A client's policy keeps only its settings and exceptions (thresholds, allowed administrators,
/// trusted products, its tenant); which checks run and how is no longer a choice per client.
///
/// A check is not assessed only when there is nothing to judge: facts other checks are built from (Catalog.AlwaysInformational), a
/// check that is not collected yet (Catalog.DeferredIds), and a check whose own input is missing — WIN-003 without an approved
/// antivirus, WIN-010 without a tenant, SYS-010 without a rule (WIN-016 uses the catalog the service keeps, 2026-12-01). Checks with a source of their
/// own (the cloud extensions of Microsoft 365, external domains and services) stay as they are: they need permissions or targets the
/// policy cannot give. Server checks of the organization are on for everyone; one whose source never delivered is not assessed
/// (OrganizationAssurance).
///
/// Production runs with the standard (Policy:Standard, default true). Tests of the earlier per-client rules switch it off.
/// </summary>
public sealed class StandardPolicy(PolicyRules rules, IConfiguration configuration)
{
    public bool Enabled { get; } = configuration.GetValue("Policy:Standard", true);

    /// <summary>The version of the standard: a new one brings every active organization's policy to it once (recalculate_policy
    /// with inputId standard:&lt;version&gt;, queued by the scheduler). 2: a full collection at least every 4 hours. 3: SYS-004
    /// ateraCustomerId (2026-12-01) reaches every saved policy. 4: Windows and Mac health checks.</summary>
    public const int Version = 4;

    /// <summary>The longest time between two full collections of an agent under the standard (owner decision 2026-11-30).</summary>
    public const int MaxScanIntervalHours = 4;

    private static readonly HashSet<string> CoreM365 = ["M365-001", "M365-002", "M365-003", "M365-004", "M365-005", "M365-006", "M365-007"];

    /// <summary>The checks every client runs: all agent checks, Microsoft 365 core and the server checks of the organization.</summary>
    public static bool Standard(CheckDefinition check) => check.Source == "agent"
        || (check.Source == "graph" && CoreM365.Contains(check.CheckId))
        || (check.Source == "server" && check.CheckId.StartsWith("SYS-", StringComparison.Ordinal));

    /// <summary>The standard form of a configuration; idempotent, and the identity when the standard is switched off.</summary>
    public JsonElement Apply(JsonElement stored, Guid? connectedTenant)
    {
        if (!Enabled) return stored;
        var policy = JsonNode.Parse(stored.GetRawText())!.AsObject();
        var checks = policy["checks"]!.AsObject();
        var active = policy["activeCheckIds"]!.AsArray().Select(n => n!.GetValue<string>()).ToHashSet(StringComparer.Ordinal);
        foreach (var check in Catalog.Checks.Where(Standard))
        {
            var id = check.CheckId;
            if (!rules.HasDefaults(id)) continue;
            // The defaults, with the client's own settings over them: an entry saved before a field was added gets that field too.
            var entry = rules.CheckDefaults(id).AsObject();
            if (checks[id] is JsonObject saved) Overlay(entry, saved);
            checks[id] = entry;
            entry.Remove("enabledReason");
            if (check.Source != "server") active.Add(id);
            if (id == "WIN-010" && entry["parameters"] is JsonObject join && join["expectedTenantId"] is null && connectedTenant is { } tenant)
                join["expectedTenantId"] = tenant.ToString();
            entry["assessmentMode"] = Assessable(id, entry) ? "assessed" : "informational";
        }
        // Data at most a few hours old: a client may collect more often, never less often than the standard.
        if (policy["agent"] is JsonObject agent && agent["scanIntervalHours"]?.GetValue<int>() > MaxScanIntervalHours)
            agent["scanIntervalHours"] = MaxScanIntervalHours;
        // Reasons belonged to enabling a check per client; nothing is enabled per client any more.
        foreach (var (_, value) in checks) (value as JsonObject)?.Remove("enabledReason");
        policy["activeCheckIds"] = new JsonArray(Catalog.Checks.Select(c => c.CheckId).Where(active.Contains)
            .Select(id => (JsonNode)JsonValue.Create(id)!).ToArray());
        return JsonSerializer.SerializeToElement(policy);
    }

    private static void Overlay(JsonObject target, JsonObject source)
    {
        foreach (var (key, value) in source)
        {
            if (value is JsonObject inner && target[key] is JsonObject existing) Overlay(existing, inner);
            else target[key] = value?.DeepClone();
        }
    }

    private static bool Assessable(string id, JsonObject entry)
    {
        if (Catalog.AlwaysInformational.Contains(id) || Catalog.DeferredIds.Contains(id)) return false;
        var parameters = entry["parameters"] as JsonObject;
        return id switch
        {
            "WIN-003" => parameters?["defenderApproved"]?.GetValue<bool>() == true || parameters?["approvedProviders"] is JsonArray { Count: > 0 },
            "WIN-010" => parameters?["expectedTenantId"] is JsonValue,
            "SYS-010" => parameters?["rules"] is JsonArray { Count: > 0 },
            _ => true,
        };
    }

    /// <summary>
    /// Brings the organization's current policy to the standard: a new revision by the system when it differs (with its own
    /// recalculation job). Run by recalculate_policy, which the scheduler queues for every active organization on a new rule version
    /// and the connection queues when a tenant becomes active. The caller holds the organization's scope.
    /// </summary>
    public async Task<bool> StandardizeAsync(DbScope scope, Guid organizationId, DateTimeOffset now, CancellationToken ct)
    {
        if (!Enabled) return false;
        var organization = await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct);
        if (organization is not { Status: "active" }) return false;
        var current = await Policies.CurrentAsync(scope, ct);
        if (current is null) return false;
        using var document = JsonDocument.Parse(current.Configuration);
        var standard = Apply(document.RootElement, await Assessment.WindowsEvaluator.ConnectedTenantAsync(scope, organizationId, ct));
        if (JsonNode.DeepEquals(JsonNode.Parse(document.RootElement.GetRawText()), JsonNode.Parse(standard.GetRawText()))) return false;
        PolicyRules.Validate(standard, tenantKnown: true);
        var revision = new PolicyRevision
        {
            OrganizationId = organizationId, Version = organization.NextPolicyVersion, EffectiveFrom = now, CreatedAt = now,
            CreatedBy = null, Configuration = standard.GetRawText(),
        };
        organization.NextPolicyVersion++;
        scope.Db.PolicyRevisions.Add(revision);
        await JobQueue.EnqueueAsync(scope, "recalculate_policy", organizationId,
            "policy:" + revision.Version.ToString(System.Globalization.CultureInfo.InvariantCulture), null, now, ct);
        AuditLog.System(scope, "policy.revision_create", "policy_revision", revision.Version.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "standard-policy", new { standard = true });
        return true;
    }
}
