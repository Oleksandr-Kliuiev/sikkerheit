using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Organizations;

/// <summary>
/// Policy v1 from the defaults of PolicyConfiguration and the rules beyond the schema (05 «Политика клиента»):
/// 422 policy_inputs_missing and 422 validation_failed.
/// </summary>
public sealed class PolicyRules
{
    private readonly string _defaults;
    private readonly Dictionary<string, string> _checkDefaults;

    public PolicyRules(ContractSchemas schemas)
    {
        var schema = schemas.Api.GetProperty("components").GetProperty("schemas").GetProperty("PolicyConfiguration");
        var defaults = Defaults(schema)!.AsObject();
        var checks = defaults["checks"]!.AsObject();
        _checkDefaults = checks.ToDictionary(c => c.Key, c => c.Value!.ToJsonString());
        // A server check is on while the policy has an entry for it: those outside the core start without one.
        foreach (var id in Catalog.OffByDefaultServerIds) checks.Remove(id);
        _defaults = defaults.ToJsonString();
    }

    /// <summary>Configuration of policy v1 of a new client: the core and the data it needs, everything else off.</summary>
    public string DefaultConfiguration => _defaults;

    /// <summary>The default settings of one check, for a policy that has no entry for it yet.</summary>
    public JsonNode CheckDefaults(string checkId) => JsonNode.Parse(_checkDefaults[checkId])!;

    public bool HasDefaults(string checkId) => _checkDefaults.ContainsKey(checkId);

    /// <summary>Checks outside the core and its data are enabled per client, each with a reason.</summary>
    public static bool NeedsReason(string checkId) => !Catalog.CoreCheckIds.Contains(checkId) && !Catalog.DataPrerequisiteIds.Contains(checkId);

    /// <summary>
    /// 422 validation_failed when a new revision newly activates a check outside the core without a reason
    /// (05 «Политика клиента»). A check that was active in the previous revision keeps working without one.
    /// </summary>
    public static void RequireEnabledReasons(JsonElement previous, JsonElement configuration)
    {
        var checks = configuration.GetProperty("checks");
        var missing = Catalog.Checks.Select(c => c.CheckId).Where(id => NeedsReason(id) && Assessment.PolicyImpact.Active(configuration, id)
            && !Assessment.PolicyImpact.Active(previous, id) && !HasReason(checks.GetProperty(id))).ToList();
        if (missing.Count > 0) throw new ApiProblemException(ProblemCodes.ValidationFailed, "A reason is required to enable " + string.Join(", ", missing));
    }

    private static bool HasReason(JsonElement check) => check.TryGetProperty("enabledReason", out var reason)
        && !string.IsNullOrWhiteSpace(reason.GetString());

    /// <param name="tenantKnown">WIN-010 assessed may leave expectedTenantId empty when the organization's active Microsoft 365
    /// connection names the tenant; callers without an organization pass true, and the writer checks it against the connection.</param>
    public static void Validate(JsonElement configuration, bool tenantKnown = false)
    {
        var active = configuration.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!).ToHashSet();
        var checks = configuration.GetProperty("checks");
        var missing = new List<string>();
        foreach (var id in active)
            if (!checks.TryGetProperty(id, out _)) missing.Add(id + " needs a check configuration");
        if (active.Any(id => id.StartsWith("MAC-", StringComparison.Ordinal)) && !active.Contains("MAC-008"))
            missing.Add("MAC-008 must be active when macOS checks are enabled");
        if (active.Any(id => id.StartsWith("LIN-", StringComparison.Ordinal)) && !active.Contains("LIN-010"))
            missing.Add("LIN-010 must be active when Linux checks are enabled");
        if (!active.Contains("WIN-011"))
        {
            missing.Add("WIN-011 must be in activeCheckIds");
        }
        if (active.Contains("WIN-004") && !active.Contains("WIN-003"))
        {
            missing.Add("WIN-004 requires WIN-003");
        }
        if (active.Contains("WIN-016") && !active.Contains("WIN-015"))
            missing.Add("WIN-016 requires WIN-015 in the same scan");
        if (checks.TryGetProperty("SYS-010", out var unwanted) && Mode(checks, "SYS-010") == "assessed")
        {
            if (!active.Contains("WIN-015")) missing.Add("SYS-010 assessed requires WIN-015");
            if (unwanted.GetProperty("parameters").GetProperty("rules").GetArrayLength() == 0) missing.Add("SYS-010 assessed needs at least one rule");
        }
        if (Mode(checks, "WIN-003") == "assessed")
        {
            var parameters = checks.GetProperty("WIN-003").GetProperty("parameters");
            if (parameters.GetProperty("approvedProviders").GetArrayLength() == 0
                && !parameters.GetProperty("defenderApproved").GetBoolean())
            {
                missing.Add("WIN-003 assessed needs approvedProviders or defenderApproved");
            }
        }
        if (!tenantKnown && Mode(checks, "WIN-010") == "assessed"
            && checks.GetProperty("WIN-010").GetProperty("parameters").GetProperty("expectedTenantId").ValueKind == JsonValueKind.Null)
        {
            missing.Add("WIN-010 assessed needs expectedTenantId");
        }
        // M365-007 is deferred: it is not collected, so «assessed» would give every user unknown/missing_observation (05).
        foreach (var deferred in Catalog.DeferredIds.Where(id => Mode(checks, id) == "assessed"))
        {
            missing.Add(deferred + " is not collected yet and can only be informational");
        }
        if (missing.Count > 0)
        {
            throw new ApiProblemException(ProblemCodes.PolicyInputsMissing, string.Join("; ", missing));
        }

        var invalid = new List<string>();
        AssurancePolicyRules.Validate(checks, invalid);
        if (checks.TryGetProperty("MAC-014", out var apps))
        {
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var target in apps.GetProperty("parameters").GetProperty("minimumVersions").EnumerateArray())
            {
                var minimum = target.GetProperty("minimumVersion").GetString()!;
                if (!ids.Add(target.GetProperty("bundleId").GetString()!) ||
                    Assessment.DeviceHealthRules.CompareVersions(minimum, minimum) is null)
                {
                    invalid.Add("MAC-014 requires unique application IDs and supported numeric versions");
                    break;
                }
            }
        }
        if (checks.TryGetProperty("WIN-016", out var software)
            && software.GetProperty("parameters").GetProperty("catalog") is { ValueKind: JsonValueKind.Object } catalog)
        {
            if (catalog.GetProperty("products").EnumerateArray().Any(product => product.GetProperty("advisories")
                .EnumerateArray().Any(advisory => !Assessment.SoftwareVersionRules.ValidAdvisory(advisory))))
                invalid.Add("WIN-016 catalog contains invalid or contradictory version bounds");
            if (!Assessment.SoftwareKevFacts.ValidCatalog(catalog))
                invalid.Add("WIN-016 KEV metadata has duplicate/unrelated CVEs or invalid dates");
        }
        var agent = configuration.GetProperty("agent");
        if (agent.GetProperty("maxBatchAgeDays").GetInt32() < agent.GetProperty("maxBufferDays").GetInt32() + 1)
        {
            invalid.Add("maxBatchAgeDays must be at least maxBufferDays + 1");
        }
        var admins = checks.GetProperty("M365-005").GetProperty("parameters");
        if (admins.GetProperty("minGlobalAdmins").GetInt32() > admins.GetProperty("maxGlobalAdmins").GetInt32())
        {
            invalid.Add("minGlobalAdmins must not exceed maxGlobalAdmins");
        }
        if (checks.TryGetProperty("MAC-001", out var macDisk)
            && macDisk.GetProperty("parameters").GetProperty("warnFreeBytes").GetInt64()
                < macDisk.GetProperty("parameters").GetProperty("criticalFreeBytes").GetInt64())
            invalid.Add("MAC-001 warning threshold must not be stricter than critical");
        if (checks.TryGetProperty("LIN-001", out var linuxDisk)
            && linuxDisk.GetProperty("parameters").GetProperty("warnFreeBytes").GetInt64()
                < linuxDisk.GetProperty("parameters").GetProperty("criticalFreeBytes").GetInt64())
            invalid.Add("LIN-001 warning threshold must not be stricter than critical");
        var disk = checks.GetProperty("WIN-001").GetProperty("parameters");
        if (disk.GetProperty("warnFreePercent").GetInt32() < disk.GetProperty("criticalFreePercent").GetInt32()
            || disk.GetProperty("warnFreeBytes").GetInt64() < disk.GetProperty("criticalFreeBytes").GetInt64())
        {
            invalid.Add("WIN-001 warning thresholds must not be stricter than critical");
        }
        var signatures = checks.GetProperty("WIN-004").GetProperty("parameters");
        if (signatures.GetProperty("warnDays").GetInt32() > signatures.GetProperty("criticalDays").GetInt32())
        {
            invalid.Add("WIN-004 warnDays must not exceed criticalDays");
        }
        if (invalid.Count > 0)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, string.Join("; ", invalid));
        }
    }

    private static string Mode(JsonElement checks, string checkId) =>
        checks.GetProperty(checkId).GetProperty("assessmentMode").GetString()!;

    private static JsonNode? Defaults(JsonElement schema)
    {
        if (schema.TryGetProperty("default", out var value))
        {
            return JsonNode.Parse(value.GetRawText());
        }
        if (!schema.TryGetProperty("properties", out var properties))
        {
            return null;
        }
        var result = new JsonObject();
        foreach (var name in schema.GetProperty("required").EnumerateArray().Select(n => n.GetString()!))
        {
            result[name] = Defaults(properties.GetProperty(name));
        }
        // Optional members that carry a default (notApplicableEditionIds: Home editions for WIN-002) are part of the policy too.
        foreach (var member in properties.EnumerateObject().Where(m => !result.ContainsKey(m.Name) && m.Value.TryGetProperty("default", out _)))
        {
            result[member.Name] = Defaults(member.Value);
        }
        return result;
    }
}
