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

/// <summary>
/// The numbers of the summary cards of a report: one calculation for the HTML and for Report.summary, which is written
/// with the transition to ready and never recalculated (05 «Отчёт и покрытие»).
/// </summary>
public sealed record ReportSummary(int OpenCritical, int OpenWarning, int Opened, int Verified, double? CoverageAt,
    double? Compliance, int Unavailable, string? LastRunState, int? FreshPairs = null, int? RequiredPairs = null)
{
    public static ReportSummary From(ReportSnapshot snapshot) => new(
        snapshot.OpenAtEnd.Count(o => o.Severity == "critical"),
        snapshot.OpenAtEnd.Count(o => o.Severity == "warning"),
        snapshot.Events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Opened),
        snapshot.Events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified),
        snapshot.Coverage.CoverageAt, snapshot.Coverage.Compliance, snapshot.Unavailable.Sum(u => u.Count),
        snapshot.LastRun?.State, snapshot.Coverage.FreshPass + snapshot.Coverage.FreshFail, snapshot.Coverage.Pairs);
}
