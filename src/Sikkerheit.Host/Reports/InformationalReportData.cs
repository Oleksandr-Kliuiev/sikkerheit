using System.Text.Json;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Reports;

/// <summary>Saved explanations, not evaluated results; limited to pairs in the report's end-of-period coverage.</summary>
internal static class InformationalReportData
{
    public static async Task<IReadOnlyList<ReportInformation>> ReadAsync(DbScope scope, Guid org, CoverageResult coverage,
        string language, CancellationToken ct)
    {
        var pairs = coverage.Rows.Where(r => r is { Category: "informational", ActiveAtEnd: true })
            .ToDictionary(r => (r.SubjectType, r.SubjectKey, r.CheckId));
        return (await Assessments.ReportInformationAsync(scope, org, coverage.At, language, ct))
            .Where(r => pairs.ContainsKey((r.Subject.Type, r.Subject.Key, r.CheckId)))
            .Select(r => new ReportInformation(r.CheckId, new ReportSubject(r.Subject.Type, r.Subject.Key, r.Subject.Name), r.ObservedAt,
                r.Explanation, NativeReportFacts.Read(r.CheckId, r.Evidence, language)))
            .OrderBy(r => r.CheckId, StringComparer.Ordinal).ThenBy(r => r.Subject.Name ?? r.Subject.Key, StringComparer.Ordinal)
            .ToList();
    }

    public static async Task<bool?> AssessmentDisabledAsync(DbScope scope, Guid org, DateTimeOffset end, CancellationToken ct)
    {
        var (_, configuration) = await Policies.AtAsync(scope, org, end, ct);
        using var document = JsonDocument.Parse(configuration);
        var checks = document.RootElement.GetProperty("checks");
        var ids = document.RootElement.GetProperty("activeCheckIds").EnumerateArray().Select(x => x.GetString()!)
            .Where(id => id.StartsWith("M365-", StringComparison.Ordinal)).ToList();
        return ids.Count == 0 ? null : ids.All(id => checks.GetProperty(id).GetProperty("assessmentMode").GetString() == "informational");
    }
}
