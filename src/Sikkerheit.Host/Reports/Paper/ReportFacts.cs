namespace Sikkerheit.Host.Reports;

/// <summary>A named unknown of a report: a silent PC, Microsoft 365 as a whole, a check point without an answer or a backup job.</summary>
public sealed record ReportUnknown(string Kind, string Name, string? CheckId = null, string? ReasonKey = null,
    IReadOnlyList<string>? Subjects = null, DateTimeOffset? At = null, string? State = null);

/// <summary>
/// What the blocks of a report are built from, without any wording: the same object sets the locks, the counts of the draft and the
/// text of the report. Only source_change resolutions are improvements; every other closing is said apart (INV-265).
/// </summary>
public sealed class ReportFacts
{
    private static readonly string[] Backup = ["SYS-005", "SYS-006"];

    public IReadOnlyList<ReportEvent> New { get; }
    public IReadOnlyList<ReportEvent> Returned { get; }
    public IReadOnlySet<Guid> Unconfirmed { get; }
    public IReadOnlyList<MonthlyFix> Improved { get; }
    public IReadOnlyList<ReportEvent> Closed { get; }
    public IReadOnlyList<ReportOpenFinding> StillOpen { get; }
    /// <summary>Open issues that came up in the period through a change of policy or rules, not through a collection: not new issues, but open (v10).</summary>
    public IReadOnlyList<ReportOpenFinding> OpenedByChange { get; }
    /// <summary>Backup jobs known not to be in order (v10); jobs nobody can judge are in <see cref="Unknown"/>.</summary>
    public IReadOnlyList<ReportBackupJob> BackupsNotInOrder { get; }
    public IReadOnlyList<ReportDecision> Decisions { get; }
    /// <summary>Open findings the customer has to answer about (old Windows versions).</summary>
    public IReadOnlyList<ReportOpenFinding> AskWindows { get; }
    /// <summary>PCs silent for more than a week: only the customer knows whether they are still in use.</summary>
    public IReadOnlyList<ReportDevice> AskSilent { get; }
    public IReadOnlyList<ReportUnknown> Unknown { get; }

    /// <summary>Check points without a fresh answer, the unit of the portal's «Dekning»; at least one for each named unknown.</summary>
    public int UnknownPoints { get; }
    public ReportPeriodSummary Period { get; }

    public ReportFacts(ReportSnapshot s)
    {
        var outcomes = s.SnapshotVersion >= ReportOutcomes.Version ? ReportOutcomes.From(s) : null;
        Returned = outcomes?.Returned ?? [];
        var fresh = s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, Category: "required", Fresh: true, Result: "fail" })
            .Select(r => (r.SubjectType, r.SubjectKey, r.CheckId)).ToHashSet();
        Unconfirmed = s.OpenAtEnd.Where(o => !fresh.Contains((o.Subject.Type, o.Subject.Key, o.CheckId)))
            .Select(o => o.FindingId).ToHashSet();
        var opened = s.Events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Opened).ToList();
        var closed = outcomes?.OtherClosures ?? s.Events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.ClosedOther).ToList();
        // From v11 a reinstalled agent is not news: the old PC's issues close as retired and the same issues open again on the new
        // registration with the same name. The retirement is not shown and each issue counts once, from when it was first seen.
        var reinstalled = s.SnapshotVersion >= PaperReport.AutomaticVersion
            ? closed.Where(e => e.EventType == "subject_retired" && opened.Any(o => Same(o, e) && o.FindingId != e.FindingId))
                .Select(Key).ToHashSet()
            : [];
        _firstSeen = opened.Where(e => reinstalled.Contains(Key(e))).GroupBy(Key).ToDictionary(g => g.Key, g => g.Min(e => e.OccurredAt));
        New = outcomes?.First ?? opened.Where(e => !reinstalled.Contains(Key(e)) || e.OccurredAt == _firstSeen[Key(e)]).ToList();
        Closed = closed.Where(e => !(e.EventType == "subject_retired" && reinstalled.Contains(Key(e)))).ToList();
        Improved = outcomes?.WithAttribution(s.Monthly?.Fixes ?? s.Weekly?.Fixes) ?? s.Monthly?.Fixes ?? s.Weekly?.Fixes
            ?? s.Events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified).Select(e => new MonthlyFix(e, "unattributed")).ToList();
        StillOpen = s.OpenAtEnd.Where(o => !o.NewInPeriod && o.WorkflowState is not ("risk_accepted" or "suppressed")).ToList();
        var everyIssue = s.SnapshotVersion >= PaperReport.EveryOpenIssueVersion;
        // From v16 an issue opened by a change of checks is counted whether or not a decision followed: the report gives one number per check.
        var decidedToo = s.SnapshotVersion >= ReportChecklist.OneNumberVersion;
        OpenedByChange = everyIssue
            ? s.OpenAtEnd.Where(o => o.NewInPeriod && (decidedToo || o.WorkflowState is not ("risk_accepted" or "suppressed")) && opened.All(e => e.FindingId != o.FindingId)).ToList()
            : [];
        BackupsNotInOrder = everyIssue ? (s.Backups?.Jobs ?? []).Where(j => j.State == "fail").ToList() : [];
        Decisions = s.Decisions;
        AskWindows = s.OpenAtEnd.Where(o => o.CheckId == "SYS-002" && o.WorkflowState is "new" or "in_progress").ToList();
        AskSilent = s.SnapshotVersion >= 7 ? ReportMonitoringData.NeedAnswer(s) : [];
        Unknown = BuildUnknown(s);
        UnknownPoints = Math.Max(s.Coverage.Pairs - s.Coverage.FreshPass - s.Coverage.FreshFail, Unknown.Count);
        Period = ReportPeriodSummary.From(s, this);
    }

    private readonly Dictionary<(string, string), DateTimeOffset> _firstSeen;

    private static (string, string) Key(ReportEvent e) => (e.CheckId, e.Subject.Name ?? e.Subject.Key);

    private static bool Same(ReportEvent a, ReportEvent b) => Key(a) == Key(b);

    /// <summary>When an open issue was first seen: before a reinstall of its agent when the same issue was on the old registration (v11).</summary>
    public DateTimeOffset FirstSeen(ReportOpenFinding o) =>
        _firstSeen.TryGetValue((o.CheckId, o.Subject.Name ?? o.Subject.Key), out var first) && first < o.OpenedAt ? first : o.OpenedAt;

    /// <summary>What «Trenger svar fra dere» has to ask this month; the block cannot be removed while this is above zero.</summary>
    public int AskItems => (AskWindows.Count > 0 ? 1 : 0) + (AskSilent.Count > 0 ? 1 : 0);

    /// <summary>Named unknowns: every PC without fresh data once, Microsoft 365 when it is unknown as a whole, the check points without an
    /// answer outside those, and backup jobs without fresh facts. Unknown never counts as in order.</summary>
    private static IReadOnlyList<ReportUnknown> BuildUnknown(ReportSnapshot s)
    {
        var result = new List<ReportUnknown>();
        var silent = new List<ReportDevice>();
        if (s.Monitoring is { } monitoring)
        {
            var since = s.PeriodEnd.AddHours(-monitoring.DeviceFreshnessHours);
            var incomplete = monitoring.Devices.Where(d => !d.Fresh
                || (s.SnapshotVersion >= ReportOutcomes.Version && d.LastPartialScanAt > since));
            foreach (var device in incomplete.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (device.LastPartialScanAt > since && device.State != "dormant")
                {
                    // Keep the individual missing checks visible when only part of the scan arrived.
                    result.Add(new("partial", device.Name, At: device.LastPartialScanAt));
                    continue;
                }
                silent.Add(device);
                result.Add(new("pc", device.Name, At: device.LastResponseAt ?? device.EnrolledAt, State: device.State));
            }
        }
        var cloudWhole = s.Connection.Status is "consent_pending" or "disconnected"
                         || (s.Connection.Status == "active" && !ReportMonitoringData.CloudFresh(s));
        if (cloudWhole)
            result.Add(new("m365", "Microsoft 365", At: s.Connection.LastCollectedAt, State: s.Connection.Status));
        var silentKeys = silent.Where(d => d.Id is not null).Select(d => d.Id!.Value.ToString()).ToHashSet(StringComparer.Ordinal);
        var silentNames = silent.Select(d => d.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var backups = s.Backups is { Jobs.Count: > 0 };
        var open = s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, Category: "required" } && !(r.Fresh && r.Result is "pass" or "fail"))
            .Where(r => !silentKeys.Contains(MonthlyDeviceCoverage.DeviceKey(r.SubjectKey)) && !silentNames.Contains(HostName(r.SubjectName)))
            .Where(r => !(cloudWhole && r.CheckId.StartsWith("M365-", StringComparison.Ordinal)))
            .Where(r => !(backups && Backup.Contains(r.CheckId)));
        foreach (var group in open.GroupBy(r => (r.CheckId, Reason(r))).OrderBy(g => g.Key.CheckId, StringComparer.Ordinal))
        {
            result.Add(new("check", group.Key.CheckId, group.Key.CheckId, group.Key.Item2,
                group.Select(r => HostName(r.SubjectName) is { Length: > 0 } name ? name : r.SubjectKey)
                    .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToList()));
        }
        foreach (var job in (s.Backups?.Jobs ?? []).Where(j => j.State == "unknown"))
            result.Add(new("backup", job.Job, At: job.LastSuccessAt, State: job.ServerText));
        return result;
    }

    /// <summary>The reason a pair has no answer as a text key of the report; a stale answer has its own.</summary>
    private static string Reason(CoveragePair row) => row.CheckId == "M365-003" && row.ReasonCode == "enforcement_unconfirmed"
        ? "reason.m365_003_enforcement_unconfirmed"
        : row.ReasonCode is { } code ? "reason." + code : row.Result is "pass" or "fail" ? "paper.reason.stale" : "reason.none";

    /// <summary>«TK-PC02 — C:» → «TK-PC02»: a volume is named by its PC in report sentences.</summary>
    internal static string HostName(string? name) => name?.Split(" — ")[0] ?? "";
}
