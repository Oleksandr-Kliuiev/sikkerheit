using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.Host.Reports;

public sealed record ReportExternalEvidence(Guid AssessmentId, string CheckId, ReportSubject Subject, string Mode,
    string? Result, string? Severity, string? ReasonCode, int SourcePolicyVersion, int EvaluatedPolicyVersion,
    string RuleVersion, DateTimeOffset ObservedAt, DateTimeOffset EvaluatedAt, string Explanation,
    string Recommendation, string EvidenceAvailability, string? SourceBinding, bool LatestAtEnd,
    bool LastConfirmedFail, JsonElement? Evidence, string SourceDetails, ExternalReportSource? Source);

internal static class ExternalReportData
{
    private static readonly ContractSchemas Schemas = new();

    internal static async Task<IReadOnlyList<ReportExternalEvidence>> ReadAsync(DbScope scope, Guid org,
        DateTimeOffset start, DateTimeOffset end, CoverageResult coverage, IReadOnlyList<ReportEvent> events,
        IReadOnlyList<ReportOpenFinding> open, string language, CancellationToken ct)
    {
        var pairs = coverage.Rows.Select(r => (r.SubjectType, r.SubjectKey, r.CheckId))
            .Concat(events.Select(r => (r.Subject.Type, r.Subject.Key, r.CheckId)))
            .Concat(open.Select(r => (r.Subject.Type, r.Subject.Key, r.CheckId))).ToHashSet();
        var basis = (await Assessments.ExternalReportBasisAsync(scope, org, start, end, language, ct))
            .Where(r => pairs.Contains((r.Subject.Type, r.Subject.Key, r.CheckId))).ToArray();
        var evidence = basis.ToDictionary(r => r.Id, r => Parse(r.CheckId, r.Evidence));
        var runIds = evidence.Values.Where(e => e is not null).Select(e => e!.Value.GetProperty("runId").GetGuid()).Distinct().ToArray();
        var sources = await ExternalReportSources.ReadAsync(scope, runIds, ct);
        return basis.Select(row =>
        {
            var facts = evidence[row.Id];
            var source = facts is { } e ? sources.GetValueOrDefault(e.GetProperty("runId").GetGuid()) : null;
            if (facts is { } bound && bound.GetProperty("sourceBinding").GetString() != row.SourceBinding)
                throw new InvalidOperationException("Stored external source binding does not match its assessment");
            if (source is not null && facts is { } input && (source.ScopeId != input.GetProperty("scopeId").GetGuid()
                || source.ScopeRevision != input.GetProperty("scopeRevision").GetInt32()
                || source.SourceKind != input.GetProperty("sourceKind").GetString()
                || source.RunState != input.GetProperty("runState").GetString()
                || source.Authorization is not { } auth || auth.AssetId != input.GetProperty("assetId").GetGuid()
                || auth.AssetRevision != input.GetProperty("assetRevision").GetInt32()
                || auth.ProfileId != input.GetProperty("profileId").GetGuid()
                || auth.ProfileRevision != input.GetProperty("profileRevision").GetInt32()
                || auth.ToolVersion != input.GetProperty("toolVersion").GetString()
                || auth.ToolSha256 != input.GetProperty("toolSha256").GetString()
                || auth.RulesRevision != input.GetProperty("rulesRevision").GetString()))
                throw new InvalidOperationException("Stored external source does not match assessment evidence");
            return new ReportExternalEvidence(row.Id, row.CheckId, new(row.Subject.Type, row.Subject.Key, row.Subject.Name),
                row.Mode, row.Result, row.Severity, row.ReasonCode, row.SourcePolicyVersion, row.EvaluatedPolicyVersion,
                row.RuleVersion, row.ObservedAt, row.EvaluatedAt, row.Explanation, Texts.Recommendation(row.CheckId, language),
                row.EvidenceAvailability, row.SourceBinding, row.LatestAtEnd, row.LastConfirmedFail, facts,
                facts is null ? "no_evidence" : source is null ? "source_details_expired" : "available", source);
        }).ToArray();
    }

    private static JsonElement? Parse(string id, string? evidence)
    {
        if (evidence is null) return null;
        using var document = JsonDocument.Parse(evidence);
        if (Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", document.RootElement).Count != 0)
            throw new InvalidOperationException("Stored external evidence violates its closed contract");
        return document.RootElement.Clone();
    }
}
