namespace Sikkerheit.Host.Reports;

/// <summary>Counts individual findings. Events remain in the snapshot in journal order (time, then event id).</summary>
internal sealed class ReportOutcomes
{
    public const int Version = 21;

    public IReadOnlyList<ReportEvent> First { get; }
    public IReadOnlyList<ReportEvent> Returned { get; }
    public IReadOnlyList<ReportEvent> Verified { get; }
    public IReadOnlyList<ReportEvent> OtherClosures { get; }

    public ReportOutcomes(IEnumerable<ReportEvent> events, IEnumerable<Guid> openIds)
    {
        var open = openIds.ToHashSet();
        var ordered = events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) is not null)
            .OrderBy(e => e.OccurredAt).ToList();
        // INV-348 also applies to trend windows. A retired registration and its replacement are one device.
        var registrations = ordered.Where(e => e.EventType == "subject_retired" && e.Subject.Type is "device" or "volume")
            .Select(e => (e.CheckId, e.Subject.Type, e.Subject.Name ?? e.Subject.Key)).ToHashSet();
        var seen = new HashSet<(string, string, string)>();
        First = ordered.Where(e => e is { EventType: "opened", Cause: "source_change" }).DistinctBy(e => e.FindingId)
            .Where(e =>
            {
                var key = (e.CheckId, e.Subject.Type, e.Subject.Name ?? e.Subject.Key);
                return !registrations.Contains(key) || seen.Add(key);
            }).ToList();
        Returned = ordered.Where(e => e is { EventType: "reopened", Cause: "source_change" }).DistinctBy(e => e.FindingId).ToList();
        var last = ordered.Where(e => !open.Contains(e.FindingId)).GroupBy(e => e.FindingId)
            .Select(g => g.Last()).OrderBy(e => e.OccurredAt).ToArray();
        Verified = last.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified).ToList();
        OtherClosures = last.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.ClosedOther).ToList();
    }

    public static ReportOutcomes From(ReportSnapshot s) => new(s.Events, s.OpenAtEnd.Select(o => o.FindingId));

    public IReadOnlyList<MonthlyFix> WithAttribution(IReadOnlyList<MonthlyFix>? fixes)
    {
        var byEvent = (fixes ?? []).ToLookup(f => (f.Event.FindingId, f.Event.OccurredAt));
        return Verified.Select(e => byEvent[(e.FindingId, e.OccurredAt)].FirstOrDefault()
            ?? new MonthlyFix(e, "unattributed")).ToList();
    }
}
