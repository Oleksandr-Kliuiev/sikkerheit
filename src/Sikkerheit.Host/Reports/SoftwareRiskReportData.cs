using System.Text.Json;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Reports;

public sealed record ReportSoftwareRisk(Guid AssessmentId, ReportSubject Subject, DateTimeOffset ObservedAt,
    string Result, string? Severity, bool Fresh, string Explanation, string? KevStatus, string? KevRevision, string? KevSourceSha256)
{
    public int SourcePolicyVersion { get; init; }
    public int EvaluatedPolicyVersion { get; init; }
    public string RuleVersion { get; init; } = "";
}

/// <summary>Saved end-of-period WIN-016 explanations. No live feed or re-evaluation during report generation.</summary>
internal static class SoftwareRiskReportData
{
    internal static async Task<IReadOnlyList<ReportSoftwareRisk>> ReadAsync(DbScope scope, Guid org,
        CoverageResult coverage, string language, CancellationToken ct)
    {
        var pairs = coverage.Rows.Where(row => row.CheckId == "WIN-016" && row.ActiveAtEnd && row.Category == "required")
            .ToDictionary(row => (row.SubjectType, row.SubjectKey));
        if (pairs.Count == 0) return [];
        var names = await CollectionSnapshots.NamesAsync(scope, ct);
        var namesAndRisks = new List<ReportSoftwareRisk>();
        foreach (var row in await Assessments.SoftwareRisksAtAsync(scope, org, coverage.At, ct))
        {
            if (!pairs.TryGetValue((row.SubjectType, row.SubjectKey), out var pair)) continue;
            var name = row.DisplayName;
            if (name is null && row.DeviceId is { } device) name = names.GetValueOrDefault(device);
            var basis = row.BasisSnapshot;
            using var json = JsonDocument.Parse(basis);
            var arguments = json.RootElement.TryGetProperty("arguments", out var value) ? value : default;
            string? Argument(string key) => arguments.ValueKind == JsonValueKind.Object
                && arguments.TryGetProperty(key, out var property) && property.ValueKind == JsonValueKind.String ? property.GetString() : null;
            namesAndRisks.Add(new(row.Id, new(row.SubjectType, row.SubjectKey, name),
                row.ObservedAt, row.Result, row.Severity, pair.Fresh, Texts.Explanation(basis, language),
                Argument("kevStatus"), Argument("kevRevision"), Argument("kevSourceSha256"))
            { SourcePolicyVersion = row.SourcePolicyVersion, EvaluatedPolicyVersion = row.EvaluatedPolicyVersion, RuleVersion = row.RuleVersion });
        }
        return namesAndRisks.OrderBy(row => row.Subject.Name ?? row.Subject.Key, StringComparer.Ordinal).ToArray();
    }
}
