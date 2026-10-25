using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

internal static class MfaScopeDiagnostics
{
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
