using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Aggregate cloud evidence without exposing device, app, owner, or credential identities.</summary>
internal static class CloudReportFacts
{
    public static IReadOnlyList<ReportFact> Read(string checkId, string? evidence, string language)
    {
        if (checkId is not ("M365-008" or "M365-009" or "M365-010" or "M365-011" or "M365-012")) return [];
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        if (evidence is null) return [new(T("fact.unavailable"), unknown)];
        using var doc = JsonDocument.Parse(evidence);
        var root = doc.RootElement;
        if (checkId == "M365-010")
        {
            string Number(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number
                && v.TryGetDecimal(out var n) && n >= 0 ? n.ToString(CultureInfo.InvariantCulture) : unknown;
            return [new(T("fact.cloudScore"), Number("currentScore")), new(T("fact.cloudScoreMaximum"), Number("maxScore"))];
        }
        var field = checkId is "M365-008" or "M365-009" ? "devices" : "applications";
        var label = field == "devices" ? "fact.cloudDevices" : "fact.cloudApplications";
        var count = root.TryGetProperty(field, out var array) && array.ValueKind == JsonValueKind.Array
            ? array.GetArrayLength().ToString(CultureInfo.InvariantCulture) : unknown;
        var complete = root.TryGetProperty("complete", out var value) ? value.ValueKind switch
        {
            JsonValueKind.True => T("yes"), JsonValueKind.False => T("no"), _ => unknown
        } : unknown;
        var result = new List<ReportFact> { new(T(label), count), new(T("fact.cloudSourceComplete"), complete) };
        if (checkId is "M365-008" or "M365-009") result.AddRange(CloudDeviceFacts.Read(checkId, root, language));
        if (checkId == "M365-011") result.AddRange(CloudPermissionFacts.Read(root, language));
        if (checkId == "M365-012") result.AddRange(CloudApplicationFacts.Read(root, language));
        return result;
    }
}
