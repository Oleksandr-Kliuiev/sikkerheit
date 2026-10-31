using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

internal static class MfaScopeDiagnostics
{
    /// <summary>
    /// Complete Conditional Access What If evidence that privileged users have no MFA-requiring policy and no enforced
    /// per-user MFA. The status stays unknown: a simulation is not a sign-in and does not model Security Defaults, token
    /// claims or classic policies, so it sharpens the explanation without turning into a verdict.
    /// </summary>
    public static RuleOutcome? ReviewSimulation(JsonElement evidence)
    {
        if (!evidence.TryGetProperty("whatIf", out var simulation) || simulation.ValueKind != JsonValueKind.Object
            || !simulation.GetProperty("complete").GetBoolean())
        {
            return null;
        }
        var uncovered = simulation.GetProperty("uncoveredUsers").GetInt32();
        if (uncovered == 0) return null;
        return RuleOutcome.Unknown("enforcement_unconfirmed", "m365-003.unknown.simulated_gap", new Dictionary<string, string>
        {
            ["uncoveredUsers"] = uncovered.ToString(CultureInfo.InvariantCulture),
            ["evaluatedUsers"] = simulation.GetProperty("evaluatedUsers").GetInt32().ToString(CultureInfo.InvariantCulture),
        });
    }

    public static RuleOutcome? Review(IEnumerable<JsonElement> policies)
    {
        var roles = 0; var empty = 0; var unresolved = 0;
        foreach (var policy in policies.Where(p => p.GetProperty("state").GetString() == "enabled"))
        {
            if (!policy.TryGetProperty("scopeDiagnostics", out var e)) continue;
            roles += e.GetProperty("excludedPrivilegedRoleTemplateIds").GetArrayLength();
            empty += e.GetProperty("emptyIncludedGroupCount").GetInt32();
            unresolved += e.GetProperty("unresolvedIncludedGroupCount").GetInt32();
        }
        if (roles + empty + unresolved == 0) return null;
        return RuleOutcome.Unknown("enforcement_unconfirmed", "m365-003.unknown.scope_review", new Dictionary<string, string>
        {
            ["excludedRoles"] = roles.ToString(CultureInfo.InvariantCulture),
            ["emptyGroups"] = empty.ToString(CultureInfo.InvariantCulture),
            ["unresolvedGroups"] = unresolved.ToString(CultureInfo.InvariantCulture),
        });
    }
}
