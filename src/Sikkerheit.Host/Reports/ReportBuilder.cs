using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Reports;

public sealed record ReportSubject(string Type, string Key, string? Name);

public sealed record ReportEvent(Guid FindingId, string CheckId, ReportSubject Subject, string EventType, string Cause,
    string Severity, DateTimeOffset OccurredAt, Guid? AssessmentId = null);

public sealed record ReportOpenFinding(Guid FindingId, string CheckId, ReportSubject Subject, string Severity,
    string WorkflowState, DateTimeOffset OpenedAt, bool NewInPeriod, string? AteraTicket = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    FindingExplanation? Explanation = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    DateTimeOffset? LastFailureAt = null);

public sealed record ReportDecision(Guid FindingId, string CheckId, ReportSubject Subject, string Decision, string? Reason,
    DateTimeOffset? ReviewAt, string? DecidedBy, DateTimeOffset DecidedAt, bool InPeriod);

public sealed record ReportConnection(string Status, Guid? TenantId, string? DisplayName, string? PrimaryDomain, bool? EntraP1,
    DateTimeOffset? LastCollectedAt);

public sealed record ReportModule(string Module, string Status);

public sealed record ReportLastRun(string State, string? FailureCode, DateTimeOffset? CompletedAt, IReadOnlyList<ReportModule> Modules);

public sealed record ReportRunCount(string State, string? FailureCode, int Count);

public sealed record ReportUnavailable(string CheckId, string? ReasonCode, int Count);

public sealed record ReportFact(string Label, string Value);

/// <summary>Printed on the cover of a corrected report: which version this is and which one it replaces (v9).</summary>
public sealed record ReportReplaced(int Version, int OldVersion, DateTimeOffset OldMadeAt);

public sealed record ReportInformation(string CheckId, ReportSubject Subject, DateTimeOffset ObservedAt, string Explanation,
    IReadOnlyList<ReportFact>? Facts = null);

/// <summary>
/// Immutable basis of a report (external review F08): pairs and results, events, decisions, policy versions and the
/// connection state at generation. The HTML is rendered from it; a ready report is never rebuilt.
/// </summary>
public sealed record ReportSnapshot(
    int SnapshotVersion, Guid ReportId, Guid OrganizationId, string OrganizationName, string Timezone, string Language,
    string IsoWeek, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd, DateTimeOffset GeneratedAt,
    IReadOnlyList<int> PolicyVersions, ReportConnection Connection, ReportLastRun? LastRun, IReadOnlyList<ReportRunCount> Runs,
    IReadOnlyList<ReportEvent> Events, IReadOnlyList<ReportOpenFinding> OpenAtEnd, IReadOnlyList<ReportDecision> Decisions,
    IReadOnlyList<ReportUnavailable> Unavailable, CoverageResult Coverage, bool DetailsExpired,
    IReadOnlyList<ReportInformation>? InformationalChecks = null, bool? M365AssessmentDisabled = null,
    string Kind = "weekly", MonthlyReportData? Monthly = null, IReadOnlyList<ReportExternalEvidence>? ExternalEvidence = null,
    IReadOnlyList<ReportSoftwareRisk>? SoftwareRisks = null, ReportMonitoring? Monitoring = null, ReportBackups? Backups = null,
    ReportComposition? Composition = null, string? CommentBy = null, WeeklyReportData? Weekly = null, ReportReplaced? Replaces = null,
    ReportAgentCoverage? AgentCoverage = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    ReportInsights? Insights = null)
{
    /// <summary>v7: the sources the client has at period end (Monitoring) and the integration-aware layout. v8: the backup
    /// jobs the client asked us to watch (Backups), shown per job in the technical part and on the monthly client pages.
    /// v9: the reports are made of blocks (Composition, 05 «Состав отчёта»): the weekly report says only what changed, the monthly
    /// report answers first, facts per PC stay on the customer page, one name per check (ReportNames) and no percentages. v12: the block
    /// «Hva vi sjekker» lists every check switched on with its state (ReportChecklist, INV-349). v13: there an informational check without
    /// data says so, and an informational check of the core stays in its area (INV-350). v14: under the standard policy the list holds
    /// the assessed checks only (INV-352). v15: the reports in plain language (05 «Снимок v15», INV-355): open issues one row per check with
    /// risk and scope, priority actions, the PCs in Atera without the agent (AgentCoverage) and the details per PC in the weekly appendix.
    /// v16: one number and one name per check in a report, a partly answered check is not unknown as a whole (05 «Снимок v16», INV-357).
    /// v17: totals for every expected backup and the confirmed reasons in the technical appendix.
    /// v18: end-of-period status, changes, evidence gaps and next steps in plain language.
    /// v19: frozen comparisons, recurring issues and evidence-based maintenance.
    /// v20: accepted full scans at period end, separating partial data from silent PCs.
    /// v21: first detections, returns and final resolutions, with evidence dates for open findings.</summary>
    public const int CurrentVersion = ReportOutcomes.Version;

    public string PeriodKey => IsoWeek;

    public IEnumerable<string> CheckIds =>
        Events.Select(e => e.CheckId).Concat(OpenAtEnd.Select(o => o.CheckId)).Concat(Decisions.Select(d => d.CheckId))
            .Concat(Unavailable.Select(u => u.CheckId)).Concat(InformationalChecks?.Select(i => i.CheckId) ?? [])
            .Concat(ExternalEvidence?.Select(i => i.CheckId) ?? [])
            .Concat(SoftwareRisks is { Count: > 0 } ? ["WIN-016"] : [])
            .Distinct(StringComparer.Ordinal);
}

/// <summary>Reads everything a weekly report needs for [periodStart, periodEnd) in the organization scope.</summary>
public static class ReportBuilder
{
    public static readonly TimeSpan EvidenceRetention = TimeSpan.FromDays(90);

    public static async Task<ReportSnapshot> BuildAsync(DbScope scope, Organization organization, Report report,
        DateTimeOffset now, CancellationToken ct)
    {
        var org = organization.Id;
        var start = report.PeriodStart;
        var end = report.PeriodEnd;
        var zone = TimeZoneInfo.FindSystemTimeZoneById(report.Timezone);
        var (year, week) = ReportPeriod.WeekOf(zone, start);
        var coverage = await Coverage.PeriodAsync(scope, org, start, end, ct);
        var connection = await ConnectionAsync(scope, org, end, ct);
        var events = await EventsAsync(scope, org, start, end, ct);
        var open = await OpenAtEndAsync(scope, org, start, end, ct);
        var decisions = await DecisionsAsync(scope, org, start, end, open, ct);
        var unavailable = coverage.Rows
            .Where(r => r.ActiveAtEnd && ((r.Category == "required" && r.Result is null or "unknown")
                                          || (r.Category == "informational" && r.ReasonCode is not null)))
            .GroupBy(r => (r.CheckId, r.ReasonCode))
            .Select(g => new ReportUnavailable(g.Key.CheckId, g.Key.ReasonCode, g.Count()))
            .OrderBy(u => u.CheckId, StringComparer.Ordinal).ThenBy(u => u.ReasonCode, StringComparer.Ordinal).ToList();
        var snapshot = new ReportSnapshot(ReportSnapshot.CurrentVersion, report.Id, org, organization.Name, report.Timezone,
            report.Language, ReportService.PeriodKey(report), start, end, now,
            await PolicyVersionsAsync(scope, org, start, end, ct), connection, await LastRunAsync(scope, org, end, ct),
            await RunsAsync(scope, org, start, end, ct), events, open, decisions, unavailable, coverage,
            now - (report.Kind == "monthly" ? start : end) > EvidenceRetention,
            await InformationalReportData.ReadAsync(scope, org, coverage, report.Language, ct),
            await InformationalReportData.AssessmentDisabledAsync(scope, org, end, ct), report.Kind,
            ExternalEvidence: await ExternalReportData.ReadAsync(scope, org, start, end, coverage, events, open, report.Language, ct),
            SoftwareRisks: await SoftwareRiskReportData.ReadAsync(scope, org, coverage, report.Language, ct),
            Monitoring: await ReportMonitoringData.ReadAsync(scope, org, end, ct),
            Backups: await ReportBackupData.ReadAsync(scope, org, end, coverage, ct),
            AgentCoverage: await ReportAgentCoverageData.ReadAsync(scope, org, end, coverage, ct));
        return snapshot with { Insights = await ReportInsights.ReadAsync(scope, snapshot, ct) };
    }

    /// <summary>
    /// The full snapshot of a report or a draft: the facts of the period, the part of its kind and the composition as it will be printed,
    /// with the blocks the locks return.
    /// </summary>
    public static async Task<ReportSnapshot> CompleteAsync(DbScope scope, Organization organization, Report report, DateTimeOffset now,
        ReportContact? contact, ReportComposition? requested, CancellationToken ct)
    {
        var snapshot = await BuildAsync(scope, organization, report, now, ct);
        snapshot = report.Kind == "monthly"
            ? snapshot with { Monthly = await MonthlyReport.BuildAsync(scope, organization, snapshot, contact, ct) }
            : snapshot with { Weekly = await MonthlyReport.WeeklyAsync(scope, organization, snapshot, contact, ct) };
        var composition = ReportBlocks.Effective(report.Kind, requested, new ReportFacts(snapshot).AskItems);
        var commentBy = composition.Comment is null || report.CreatedBy is not { } author ? null
            : (await StaffDirectory.NamesAsync(scope, [author], ct)).GetValueOrDefault(author);
        return snapshot with { Composition = composition, CommentBy = commentBy, Replaces = await ReplacedAsync(scope, report, ct) };
    }

    /// <summary>What the cover says about the version this report corrects; null for a first version.</summary>
    private static async Task<ReportReplaced?> ReplacedAsync(DbScope scope, Report report, CancellationToken ct)
    {
        if (report.ReplacesReportId is not { } replaced) return null;
        var old = await scope.Db.Reports.AsNoTracking().Where(r => r.OrganizationId == report.OrganizationId && r.Id == replaced)
            .Select(r => new { r.Version, r.CreatedAt }).SingleOrDefaultAsync(ct);
        return old is null ? null : new ReportReplaced(report.Version, old.Version, old.CreatedAt);
    }

    private static ReportSubject Subject(FindingSubject subject) => new(subject.Type, subject.Key, subject.Name);

    private static async Task<IReadOnlyList<int>> PolicyVersionsAsync(DbScope scope, Guid org, DateTimeOffset start,
        DateTimeOffset end, CancellationToken ct)
    {
        var (atStart, _) = await Policies.AtAsync(scope, org, start, ct);
        var versions = new List<int> { atStart };
        foreach (var version in await Policies.VersionsInPeriodAsync(scope, org, start, end, ct))
        {
            if (!versions.Contains(version))
            {
                versions.Add(version);
            }
        }
        return versions;
    }

    private static async Task<ReportConnection> ConnectionAsync(DbScope scope, Guid org, DateTimeOffset end, CancellationToken ct)
    {
        var connection = await TenantConnections.FindAsync(scope, org, ct);
        var state = TenantConnections.StatusAt(connection, end);
        if (state == "not_connected" || connection is null)
            return new ReportConnection("not_connected", null, null, null, null, null);
        return new ReportConnection(state, connection.EntraTenantId, connection.TenantDisplayName,
            connection.PrimaryDomain, connection.EntraP1, await CollectionRuns.LastCollectedBeforeAsync(scope, org, end, ct));
    }

    private static async Task<ReportLastRun?> LastRunAsync(DbScope scope, Guid org, DateTimeOffset end, CancellationToken ct)
    {
        if (await CollectionRuns.LastFinishedBeforeAsync(scope, org, end, ct) is not { } run)
        {
            return null;
        }
        using var capabilities = JsonDocument.Parse(run.Capabilities);
        var modules = capabilities.RootElement.EnumerateArray()
            .Select(m => new ReportModule(m.GetProperty("module").GetString()!, m.GetProperty("status").GetString()!)).ToList();
        return new ReportLastRun(run.State, run.FailureCode, run.CompletedAt, modules);
    }

    private static async Task<IReadOnlyList<ReportRunCount>> RunsAsync(DbScope scope, Guid org, DateTimeOffset start,
        DateTimeOffset end, CancellationToken ct) =>
        (await CollectionRuns.CountsAsync(scope, org, start, end, ct))
        .Select(r => new ReportRunCount(r.State, r.FailureCode, r.Count)).ToList();

    private static async Task<IReadOnlyList<ReportEvent>> EventsAsync(DbScope scope, Guid org, DateTimeOffset start,
        DateTimeOffset end, CancellationToken ct) =>
        (await FindingHistory.StateEventsAsync(scope, org, start, end, ct))
        .Select(ToEvent).ToList();

    internal static ReportEvent ToEvent(FindingStateEvent e) =>
        new(e.FindingId, e.CheckId, Subject(e.Subject), e.EventType, e.Cause, e.Severity, e.OccurredAt, e.AssessmentId);

    /// <summary>Findings open at periodEnd, reconstructed from events: state, workflow and severity before the end.</summary>
    private static async Task<IReadOnlyList<ReportOpenFinding>> OpenAtEndAsync(DbScope scope, Guid org, DateTimeOffset start,
        DateTimeOffset end, CancellationToken ct)
    {
        var tickets = await FindingHistory.AteraTicketsAsync(scope, org, ct);
        var rows = await FindingHistory.OpenAtAsync(scope, org, end, ct);
        var reasons = await AssessmentReasons.AtAsync(scope, org, rows, end, ct);
        return rows
            .Select(o => new ReportOpenFinding(o.FindingId, o.CheckId, Subject(o.Subject), o.Severity, o.WorkflowState, o.OpenedAt,
                o.OpenedAt >= start, tickets.GetValueOrDefault(o.FindingId), reasons.GetValueOrDefault(o.FindingId), o.LastFailureAt))
            .ToList();
    }

    /// <summary>Risk decisions in force at periodEnd for findings open at the end (accepted and suppressed apart).</summary>
    private static async Task<IReadOnlyList<ReportDecision>> DecisionsAsync(DbScope scope, Guid org, DateTimeOffset start,
        DateTimeOffset end, IReadOnlyList<ReportOpenFinding> open, CancellationToken ct)
    {
        var workflow = open.ToDictionary(o => o.FindingId, o => o.WorkflowState);
        var inForce = (await RiskDecisions.LatestBeforeAsync(scope, org, end, ct))
            .Where(d => d.Decision is "risk_accepted" or "suppressed" && workflow.GetValueOrDefault(d.FindingId) == d.Decision
                        && !(d.ReviewAt <= end))
            .ToList();
        var names = await StaffDirectory.NamesAsync(scope, inForce.Select(d => d.DecidedBy).Distinct().ToList(), ct);
        return inForce
            .Select(d => new ReportDecision(d.FindingId, d.CheckId, Subject(d.Subject), d.Decision, d.Reason, d.ReviewAt,
                names.GetValueOrDefault(d.DecidedBy), d.DecidedAt, d.DecidedAt >= start))
            .OrderBy(d => d.CheckId, StringComparer.Ordinal).ThenBy(d => d.Subject.Name ?? d.Subject.Key, StringComparer.Ordinal)
            .ToList();
    }
}
