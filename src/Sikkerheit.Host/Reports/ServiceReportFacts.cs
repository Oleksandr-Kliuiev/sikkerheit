using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

internal static class ServiceReportFacts
{
    internal static IReadOnlyList<ReportFact> Read(string id, string? evidence, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        if (evidence is null) return [new(T("fact.unavailable"), T("unknownValue"))];
        using var document = JsonDocument.Parse(evidence); var e = document.RootElement;
        var rows = new List<ReportFact>();
        void Field(JsonElement source, string key, string label, bool state = false)
        {
            var v = source.TryGetProperty(key, out var found) ? found : default;
            var text = v.ValueKind switch
            {
                JsonValueKind.True => T("yes"), JsonValueKind.False => T("no"),
                JsonValueKind.Number => v.GetRawText(),
                JsonValueKind.String when state && ReportTexts.Has("domain.value." + v.GetString()) => T("domain.value." + v.GetString()),
                JsonValueKind.String when key == "toolVersion" && v.GetString() is { Length: <= 80 } version => version,
                JsonValueKind.String when key == "notAfter" && v.TryGetDateTimeOffset(out var date) => date.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture),
                JsonValueKind.String when key == "evidenceKind" && ReportTexts.Has("service.value." + v.GetString()) => T("service.value." + v.GetString()),
                _ => T("unknownValue"),
            };
            rows.Add(new(T(label), text));
        }
        Field(e, "sourceKind", "fact.domainProvenance", true); Field(e, "checkStatus", "fact.domainCheckStatus", true);
        Field(e, "toolVersion", "fact.domainToolVersion");
        if (e.TryGetProperty("limitations", out var limitations) && limitations.ValueKind == JsonValueKind.Array)
            foreach (var limitation in limitations.EnumerateArray())
                if (limitation.ValueKind == JsonValueKind.String && ReportTexts.Has("service.limit." + limitation.GetString()))
                    rows.Add(new(T("service.limitations"), T("service.limit." + limitation.GetString())));
        if (!e.TryGetProperty("facts", out var facts) || facts.ValueKind != JsonValueKind.Object) return rows;
        switch (id)
        {
            case "TLS-001": Field(facts, "trusted", "service.fact.trusted"); break;
            case "TLS-002": Field(facts, "matches", "service.fact.matches"); break;
            case "TLS-003": Field(facts, "notAfter", "service.fact.notAfter"); break;
            case "TLS-004":
                foreach (var key in new[] { "tls10", "tls11", "tls12", "tls13" }) Field(facts, key, "service.fact." + key);
                break;
            case "TLS-005": Field(facts, "weakCipherCount", "service.fact.weakCiphers"); break;
            case "SSH-001":
                Field(facts, "weakAlgorithmCount", "service.fact.weakAlgorithms");
                Field(facts, "hostKeyMinimumBits", "service.fact.hostKeyBits"); break;
            case "WEB-001" or "WEB-002" or "WEB-003":
                Field(facts, "matched", "service.fact.matched"); Field(facts, "evidenceKind", "service.fact.evidenceKind"); break;
        }
        return rows;
    }
}
