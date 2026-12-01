using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Allowlisted summaries for immutable snapshots. Scope UUIDs, hashes and DNS records stay out of the report.</summary>
internal static class DomainReportFacts
{
    /// <param name="legacyLabels">Labels as rendered before snapshot v7, for facts read again from an older snapshot.</param>
    internal static IReadOnlyList<ReportFact> Read(string checkId, string? evidence, string language, bool legacyLabels = false)
    {
        string T(string key) => ReportTexts.Get(key, language);
        if (evidence is null) return [new(T("fact.unavailable"), T("unknownValue"))];
        using var document = JsonDocument.Parse(evidence);
        var e = document.RootElement; var rows = new List<ReportFact>();
        void Field(JsonElement source, string key, string label, bool state = false)
        {
            var value = source.TryGetProperty(key, out var found) ? found : default;
            var text = value.ValueKind switch
            {
                JsonValueKind.True => T("yes"), JsonValueKind.False => T("no"), JsonValueKind.Number => value.GetRawText(),
                JsonValueKind.String when state && ReportTexts.Has("domain.value." + value.GetString()) => T("domain.value." + value.GetString()),
                JsonValueKind.String when !state && key == "toolVersion" && value.GetString() is { Length: <= 80 } version => version,
                _ => T("unknownValue"),
            };
            rows.Add(new(T("fact.domain" + label), text));
        }
        Field(e, "sourceKind", "Provenance", true); Field(e, "checkStatus", "CheckStatus", true);
        Field(e, "toolVersion", "ToolVersion"); Field(e, "dkimStatus", "Dkim", true);
        if (!e.TryGetProperty("facts", out var f) || f.ValueKind != JsonValueKind.Object) return rows;
        if (checkId == "DNS-005") { Field(f, "validated", "Validated"); return rows; }
        Field(f, checkId == "DNS-003" ? "policyPresent" : "recordPresent", "Present"); Field(f, "valid", "Valid");
        if (checkId == "DNS-001")
        {
            Field(f, "lookupCount", "Lookups"); Field(f, "allAction", "All", true);
            if (f.TryGetProperty("authorization", out var authorization) && authorization.ValueKind == JsonValueKind.Object)
            {
                Field(authorization, "complete", "AnalysisComplete"); Field(authorization, "ipv4PassPrefixMinimum", "Ipv4Prefix");
                Field(authorization, "ipv6PassPrefixMinimum", "Ipv6Prefix");
            }
        }
        if (checkId == "DNS-002")
        {
            Field(f, "policy", "Policy", true);
            if (f.TryGetProperty("legacyPercentage", out var percentage) && percentage.ValueKind == JsonValueKind.Object)
            {
                var label = legacyLabels ? "Percentage" : "PercentageShare";
                Field(percentage, "valid", label + "Valid"); Field(percentage, "value", label);
            }
        }
        if (checkId == "DNS-003") Field(f, "mode", "Mode", true);
        return rows;
    }
}
