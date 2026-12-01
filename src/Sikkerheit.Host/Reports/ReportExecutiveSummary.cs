namespace Sikkerheit.Host.Reports;

public sealed record ReportPriority(string CheckId, string Severity, int Count);

/// <summary>Derived only from the immutable snapshot. Accepted/suppressed issues remain in totals, not in action suggestions.</summary>
public sealed record ReportExecutiveSummary(int FreshRequired, int Required, bool ObservedInPeriod,
    int AcceptedRisks, int SuppressedIssues, IReadOnlyList<ReportPriority> Priorities, int AdditionalChecks)
{
    public static ReportExecutiveSummary From(ReportSnapshot snapshot)
    {
        var priorities = snapshot.OpenAtEnd.Where(f => f.WorkflowState is not ("risk_accepted" or "suppressed"))
            .GroupBy(f => f.CheckId, StringComparer.Ordinal)
            .Select(group => new ReportPriority(group.Key,
                group.Any(f => f.Severity == "critical") ? "critical" : "warning", group.Count()))
            .OrderBy(p => p.Severity == "critical" ? 0 : 1).ThenByDescending(p => p.Count)
            .ThenBy(p => p.CheckId, StringComparer.Ordinal).ToArray();
        bool InPeriod(DateTimeOffset? at) => at >= snapshot.PeriodStart && at < snapshot.PeriodEnd;
        return new(snapshot.Coverage.FreshPass + snapshot.Coverage.FreshFail, snapshot.Coverage.Pairs,
            snapshot.Coverage.Rows.Any(row => InPeriod(row.ObservedAt))
                || snapshot.InformationalChecks?.Any(row => InPeriod(row.ObservedAt)) == true,
            snapshot.OpenAtEnd.Count(f => f.WorkflowState == "risk_accepted"),
            snapshot.OpenAtEnd.Count(f => f.WorkflowState == "suppressed"),
            priorities.Take(3).ToArray(), Math.Max(0, priorities.Length - 3));
    }
}
