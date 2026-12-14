using System.Text.Json.Serialization;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// How a state event of a finding counts in a weekly report and in the weekly summary across customers (05 «Отчёт и
/// покрытие», «Сводка недель по всем клиентам»): only the source opens and fixes; every other closing is not a fix.
/// </summary>
public static class ReportEventClass
{
    public const string Opened = "opened";
    public const string Verified = "verified";
    public const string OpenedOther = "openedOther";
    public const string ClosedOther = "closedOther";

    /// <summary>The class of a state event, or null for an event that changes no technical state.</summary>
    public static string? Of(string eventType, string cause) => (eventType, cause) switch
    {
        ("opened" or "reopened", "source_change") => Opened,
        ("resolved", "source_change") => Verified,
        ("opened" or "reopened", _) => OpenedOther,
        ("resolved" or "policy_changed" or "subject_retired", _) => ClosedOther,
        _ => null,
    };
}

/// <summary>Reader-facing counts derived from the same groups as the document. No device names or other evidence.</summary>
public sealed record ReportPeriodSummary(int NewFindings, int FromCheckChanges, int ConfirmedFixes, int OtherClosures,
    int Devices, int FreshDevices, int? AteraPcs, int? MissingAgents, bool NoAnswers, bool CloudMissing, bool M365AssessmentDisabled,
    int UnknownBackups, DateOnly? PartialFrom,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? ReturnedFindings = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? UnconfirmedOpen = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? UnconfirmedCritical = null)
{
    internal static ReportPeriodSummary From(ReportSnapshot s, ReportFacts facts)
    {
        var devices = s.Monitoring?.Devices ?? [];
        var changes = facts.OpenedByChange.Count;
        var days = s.Monthly?.Days;
        var first = days?.FirstOrDefault(d => d.Coverage.Pairs > 0)?.Date;
        var partialFrom = days is { Count: > 0 } && first > days[0].Date ? first : null;
        var distinct = s.SnapshotVersion >= ReportOutcomes.Version;
        return new(facts.New.Count + (!distinct && s.Kind == "monthly" ? changes : 0), changes, facts.Improved.Count, facts.Closed.Count,
            devices.Count, devices.Count(d => d.Fresh), s.AgentCoverage?.AteraPcs, s.AgentCoverage?.WithoutAgent,
            !s.Coverage.Rows.Any(r => r is { ActiveAtEnd: true, Category: "required", Fresh: true, Result: "pass" or "fail" }),
            facts.Unknown.Any(u => u.Kind == "m365"), s.M365AssessmentDisabled == true, facts.Unknown.Count(u => u.Kind == "backup"), partialFrom,
            distinct ? facts.Returned.Count : null, distinct ? facts.Unconfirmed.Count : null,
            distinct ? s.OpenAtEnd.Count(o => o.Severity == "critical" && facts.Unconfirmed.Contains(o.FindingId)) : null);
    }
}

/// <summary>
/// The numbers of the summary cards of a report: one calculation for the HTML and for Report.summary, which is written
/// with the transition to ready and never recalculated (05 «Отчёт и покрытие»).
/// </summary>
public sealed record ReportSummary(int OpenCritical, int OpenWarning, int Opened, int Verified, double? CoverageAt,
    double? Compliance, int Unavailable, string? LastRunState, int? FreshPairs = null, int? RequiredPairs = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ReportPeriodSummary? Period = null)
{
    public static ReportSummary From(ReportSnapshot snapshot, ReportFacts? facts = null)
    {
        var period = snapshot.SnapshotVersion >= PaperReport.ClarityVersion ? (facts ?? new ReportFacts(snapshot)).Period : null;
        var distinct = snapshot.SnapshotVersion >= ReportOutcomes.Version;
        return new(
            snapshot.OpenAtEnd.Count(o => o.Severity == "critical"),
            snapshot.OpenAtEnd.Count(o => o.Severity == "warning"),
            distinct ? period!.NewFindings : snapshot.Events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Opened),
            distinct ? period!.ConfirmedFixes : snapshot.Events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified),
            snapshot.Coverage.CoverageAt, snapshot.Coverage.Compliance, snapshot.Unavailable.Sum(u => u.Count),
            snapshot.LastRun?.State, snapshot.Coverage.FreshPass + snapshot.Coverage.FreshFail, snapshot.Coverage.Pairs,
            period);
    }
}
