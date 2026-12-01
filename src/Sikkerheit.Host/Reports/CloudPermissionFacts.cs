using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Counts observed app/permission pairs only; permission names and app identifiers are not emitted.</summary>
internal static class CloudPermissionFacts
{
    public static IReadOnlyList<ReportFact> Read(JsonElement root, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        string Count(int? count) => count?.ToString(CultureInfo.InvariantCulture) ?? unknown;
        int? incomplete = 0, application = 0, delegated = 0;
        if (!root.TryGetProperty("applications", out var apps) || apps.ValueKind != JsonValueKind.Array)
            incomplete = application = delegated = null;
        else foreach (var app in apps.EnumerateArray())
        {
            if (app.ValueKind != JsonValueKind.Object)
            { incomplete = application = delegated = null; break; }
            if (!app.TryGetProperty("permissionsComplete", out var complete) || complete.ValueKind != JsonValueKind.True)
                incomplete++;
            if (app.TryGetProperty("applicationPermissions", out var ap) && ap.ValueKind == JsonValueKind.Array)
                application += ap.GetArrayLength();
            else application = null;
            if (app.TryGetProperty("delegatedPermissions", out var dp) && dp.ValueKind == JsonValueKind.Array)
                delegated += dp.GetArrayLength();
            else delegated = null;
        }
        return [new(T("fact.appsIncompletePermissions"), Count(incomplete)),
            new(T("fact.observedAppPermissions"), Count(application)), new(T("fact.observedDelegatedPermissions"), Count(delegated))];
    }
}
