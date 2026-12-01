using Sikkerheit.Contracts;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Jobs;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

public sealed record ReportContact(string? Name, string? Phone, string? Email);
public sealed record MonthlyDay(DateOnly Date, CoverageResult Coverage, IReadOnlyList<ReportRunCount>? Runs = null,
    IReadOnlyDictionary<string, string>? States = null, IReadOnlyList<string>? RequiredChecks = null,
    int? Devices = null, int? FreshDevices = null, int? Users = null);
public sealed record MonthlyWeek(string Key, DateTimeOffset Start, DateTimeOffset End, bool Partial,
    int Critical, int Warning, int Opened, int Verified, bool Observed = true);
public sealed record MonthlyFix(ReportEvent Event, string Attribution, string? By = null);
public sealed record MonthlyOpenWork(Guid FindingId, string? Assignee, DateTimeOffset? DueAt);
public sealed record MonthlyGridRow(string Family, IReadOnlyList<string> Checks, IReadOnlyList<string> States,
    DateOnly Since, bool SinceTruncated);
/// <summary>A critical issue found after the month ended and still open when the report was made (the «Etter månedsslutt» box).</summary>
public sealed record MonthlyAfter(Guid FindingId, string CheckId, ReportSubject Subject, DateTimeOffset FoundAt);
public sealed record MonthlyReportData(IReadOnlyList<MonthlyWeek> Trend, IReadOnlyList<MonthlyDay> Days,
    IReadOnlyList<MonthlyFix> Fixes, IReadOnlyList<MonthlyGridRow> Grid, IReadOnlyList<MonthlyOpenWork> Work,
    int OpenAtStart, int ClosedOther, DateOnly HistoryFrom, ReportContact? Contact, int? CriticalAtStart = null,
    IReadOnlyList<MonthlyAfter>? After = null);
/// <summary>What the weekly report adds to the snapshot: how each verified fix came about, and the shared contact line.</summary>
public sealed record WeeklyReportData(IReadOnlyList<MonthlyFix> Fixes, ReportContact? Contact);

/// <summary>Calendar-month projection. All data is read inside the report's organization transaction and then frozen.</summary>
public static class MonthlyReport
{
    public static IReadOnlyList<(string Key, DateTimeOffset Start, DateTimeOffset End, bool Partial)> TrendWindows(
        TimeZoneInfo zone, DateTimeOffset end)
    {
        var last = ReportPeriod.WeekOf(zone, end.AddTicks(-1));
        var keys = new List<(int Year, int Week)> { last };
        while (keys.Count < 12) keys.Insert(0, ReportPeriod.Previous(keys[0].Year, keys[0].Week));
        return keys.Select(key =>
        {
            var window = ReportPeriod.Week(zone, key.Year, key.Week);
            var until = window.End < end ? window.End : end;
            return (ReportPeriod.Key(key.Year, key.Week), window.Start, until, until != window.End);
        }).ToArray();
    }

    public static IReadOnlyDictionary<string, IReadOnlyList<string>> Families => Catalog.ReportGrid;

    public static string DayState(IEnumerable<CoveragePair> pairs)
    {
        var active = pairs.Where(p => p.ActiveAtEnd && p.Category != "not_applicable").ToList();
        // Missing/informational/stale pairs must never make a complete family look green.
        if (active.Count == 0 || active.Any(p => p.Category != "required" || !p.Fresh || p.Result is null or "unknown"))
            return "unknown";
        if (active.Any(p => p.Result == "fail" && p.Severity == "critical")) return "crit";
        return active.Any(p => p.Result == "fail") ? "warn" : "ok";
    }

    public static string Attribution(string check, DateTimeOffset opened, DateTimeOffset closed,
        IEnumerable<DateTimeOffset> signals) => Catalog.SelfClosingChecks.Contains(check) ? "automatic"
        : signals.Any(t => t >= opened && t < closed) ? "technician" : "unattributed";

    /// <summary>Keep daily assurance and totals, not hundreds of copies of all per-subject assessment rows.</summary>
    public static MonthlyDay Compact(MonthlyDay day, JsonElement? policy = null)
    {
        var required = day.Coverage.Rows.Where(p => p.ActiveAtEnd && p.Category == "required")
            .Select(p => p.CheckId).Distinct(StringComparer.Ordinal).ToArray();
        var mapped = Families.Values.SelectMany(v => v).ToHashSet(StringComparer.Ordinal);
        var sets = Families.Select(f => (f.Key, f.Value.AsEnumerable())).Concat(new[]
        {
            ("other_m365", required.Where(id => id.StartsWith("M365-", StringComparison.Ordinal) && !mapped.Contains(id))),
            ("other_pc", required.Where(id => !id.StartsWith("M365-", StringComparison.Ordinal) && !mapped.Contains(id))),
        });
        var states = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (family, members) in sets)
        {
            var ids = members.ToHashSet(StringComparer.Ordinal);
            if (required.Any(ids.Contains)) states[family] = DayState(day.Coverage.Rows.Where(p => ids.Contains(p.CheckId)));
        }
        var devices = day.Coverage.Rows.Where(p => p.ActiveAtEnd && p.SubjectType == "device").GroupBy(p => p.SubjectKey).ToArray();
        bool HasFreshData(CoveragePair pair) => policy is null ? pair.Fresh && pair.ObservedAt.HasValue
            : pair.ObservedAt is { } observed && pair.ReasonCode is null && Catalog.Check(pair.CheckId).Source == "agent"
              && policy.Value.GetProperty("checks").TryGetProperty(pair.CheckId, out var setting)
              && observed > day.Coverage.At.AddHours(-setting.GetProperty("freshnessWindowHours").GetInt32());
        var freshKeys = day.Coverage.Rows.Where(HasFreshData).Select(p => MonthlyDeviceCoverage.DeviceKey(p.SubjectKey))
            .ToHashSet(StringComparer.Ordinal);
        return day with
        {
            Coverage = day.Coverage with { Rows = [] }, States = states, RequiredChecks = required,
            Devices = devices.Length, FreshDevices = devices.Count(g => freshKeys.Contains(g.Key)),
            Users = day.Coverage.Rows.Count(p => p.ActiveAtEnd && p.CheckId == "M365-001"),
        };
    }

    public static IReadOnlyList<MonthlyGridRow> Grid(IReadOnlyList<MonthlyDay> history, DateOnly monthStart)
    {
        var mapped = Families.Values.SelectMany(v => v).ToHashSet(StringComparer.Ordinal);
        var sets = Families.Select(f => (f.Key, f.Value.AsEnumerable())).Concat(new[]
        {
            ("other_m365", history.SelectMany(d => d.RequiredChecks ?? d.Coverage.Rows.Select(p => p.CheckId).ToArray())
                .Where(id => id.StartsWith("M365-", StringComparison.Ordinal) && !mapped.Contains(id)).Distinct()),
            ("other_pc", history.SelectMany(d => d.RequiredChecks ?? d.Coverage.Rows.Select(p => p.CheckId).ToArray())
                .Where(id => !id.StartsWith("M365-", StringComparison.Ordinal) && !mapped.Contains(id)).Distinct()),
        });
        var result = new List<MonthlyGridRow>();
        foreach (var (family, members) in sets)
        {
            var checks = members.ToHashSet(StringComparer.Ordinal);
            if (!history.Any(d => d.Date >= monthStart && (d.RequiredChecks is { } required ? required.Any(checks.Contains)
                    : d.Coverage.Rows.Any(p => checks.Contains(p.CheckId) && p.ActiveAtEnd && p.Category == "required")))) continue;
            var states = history.Select(d => d.States is { } saved ? saved.GetValueOrDefault(family, "unknown")
                : DayState(d.Coverage.Rows.Where(p => checks.Contains(p.CheckId)))).ToArray();
            var index = states.Length - 1;
            while (index > 0 && states[index - 1] == states[^1]) index--;
            result.Add(new(family, checks.Order(StringComparer.Ordinal).ToArray(),
                history.Select((d, i) => (d, i)).Where(x => x.d.Date >= monthStart).Select(x => states[x.i]).ToArray(),
                history[index].Date, index == 0));
        }
        return result;
    }

    public static async Task<MonthlyReportData> BuildAsync(DbScope scope, Organization organization, ReportSnapshot snapshot,
        ReportContact? contact, CancellationToken ct)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById(snapshot.Timezone);
        var end = snapshot.PeriodEnd;
        var start = snapshot.PeriodStart;
        var monthStart = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(start, zone).DateTime);
        var monthEnd = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(end, zone).DateTime);
        // Raw observations expire at 90 days. Daily history uses retained assessments (12 months), not scan batches.
        var lowerBound = snapshot.GeneratedAt - RetentionPurgeJob.History;
        var available = organization.CreatedAt > lowerBound ? organization.CreatedAt : lowerBound;
        var historyStart = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(available, zone).DateTime);
        // Keep all month cells, including unknown days before onboarding or the retained-history boundary.
        var from = historyStart < monthStart ? historyStart : monthStart;
        var days = new List<MonthlyDay>();
        var devices = await MonthlyDeviceReads.ReadAsync(scope, organization.Id, ct);
        var configurations = new Dictionary<int, JsonElement>();
        for (var day = from; day < monthEnd; day = day.AddDays(1))
        {
            var at = ReportPeriod.Day(zone, day.AddDays(1)).AddTicks(-1);
            var counts = day >= monthStart ? (await CollectionRuns.CountsAsync(scope, organization.Id,
                ReportPeriod.Day(zone, day), at.AddTicks(1), ct))
                .Select(r => new ReportRunCount(r.State, r.FailureCode, r.Count)).ToArray() : null;
            var coverage = await Coverage.AtAsync(scope, organization.Id, at, ct);
            if (!configurations.TryGetValue(coverage.PolicyVersion, out var policy))
            {
                using var document = JsonDocument.Parse((await Policies.GetAsync(scope, coverage.PolicyVersion, ct))!.Configuration);
                policy = document.RootElement.Clone();
                configurations.Add(coverage.PolicyVersion, policy);
            }
            days.Add(Compact(new(day, MonthlyDeviceCoverage.Complete(coverage, devices, policy), counts), policy));
        }
        var trend = new List<MonthlyWeek>();
        foreach (var window in TrendWindows(zone, end))
        {
            var until = window.End;
            var open = await FindingHistory.OpenAtAsync(scope, organization.Id, until, ct);
            var events = await FindingHistory.StateEventsAsync(scope, organization.Id, window.Start, until, ct);
            trend.Add(new(window.Key, window.Start, until, window.Partial,
                open.Count(o => o.Severity == "critical"), open.Count(o => o.Severity == "warning"),
                events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Opened),
                events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified),
                until > organization.CreatedAt && until > lowerBound));
        }
        var work = await MonthlyFindingReads.ReadAsync(scope, organization.Id, end, ct);
        var names = await StaffDirectory.NamesAsync(scope, work.Where(w => w.AssigneeId.HasValue)
            .Select(w => w.AssigneeId!.Value).Distinct().ToArray(), ct);
        var fixes = await FixesAsync(scope, organization, snapshot, lowerBound, end, work, names, ct);
        var openAtStart = await FindingHistory.OpenAtAsync(scope, organization.Id, start, ct);
        // Critical issues found after the month ended: the report names them apart and they count in the next month.
        var after = (await FindingHistory.OpenAtAsync(scope, organization.Id, snapshot.GeneratedAt, ct))
            .Where(o => o.Severity == "critical" && o.OpenedAt >= end)
            .OrderBy(o => o.OpenedAt)
            .Select(o => new MonthlyAfter(o.FindingId, o.CheckId, new(o.Subject.Type, o.Subject.Key, o.Subject.Name), o.OpenedAt)).ToArray();
        return new(trend, days.Where(d => d.Date >= monthStart).ToArray(), fixes, Grid(days, monthStart),
            work.Select(w => new MonthlyOpenWork(w.FindingId,
                w.AssigneeId is { } id ? names.GetValueOrDefault(id) : null, w.DueAt)).ToArray(),
            openAtStart.Count,
            snapshot.Events.Count(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.ClosedOther),
            historyStart, contact, openAtStart.Count(o => o.Severity == "critical"), after);
    }

    /// <summary>Every verified fix of the snapshot with how it came about, for the weekly and the monthly report alike.</summary>
    public static async Task<IReadOnlyList<MonthlyFix>> FixesAsync(DbScope scope, Organization organization, ReportSnapshot snapshot,
        DateTimeOffset lowerBound, DateTimeOffset end, IReadOnlyList<MonthlyFindingWork> work, IReadOnlyDictionary<Guid, string?> names,
        CancellationToken ct)
    {
        var scanSignals = await MonthlyScanReads.ReadAsync(scope, organization.Id, lowerBound, end, ct);
        var stateEvents = await FindingHistory.StateEventsAsync(scope, organization.Id, lowerBound, end, ct);
        return snapshot.Events.Where(e => ReportEventClass.Of(e.EventType, e.Cause) == ReportEventClass.Verified)
            .Select(e =>
            {
                // A signal from an earlier episode of a reopened finding is not evidence of work in this episode.
                var opened = stateEvents.Where(p => p.FindingId == e.FindingId && p.OccurredAt < e.OccurredAt
                    && p.EventType is "opened" or "reopened").Select(p => p.OccurredAt).DefaultIfEmpty(lowerBound).Max();
                var signals = work.FirstOrDefault(w => w.FindingId == e.FindingId)?.Signals ?? [];
                signals = signals.Concat(scanSignals.Where(s => s.SubjectKey == e.Subject.Key || e.Subject.Key.StartsWith(s.SubjectKey + "/", StringComparison.Ordinal)).Select(s => s.RequestedAt)).ToArray();
                var by = work.FirstOrDefault(w => w.FindingId == e.FindingId)?.AssigneeId is { } assignee ? names.GetValueOrDefault(assignee) : null;
                return new MonthlyFix(e, Attribution(e.CheckId, opened, e.OccurredAt, signals), by);
            }).ToArray();
    }

    /// <summary>The fixes of a week and the contact line; read at generation like the rest of the snapshot.</summary>
    public static async Task<WeeklyReportData> WeeklyAsync(DbScope scope, Organization organization, ReportSnapshot snapshot, ReportContact? contact, CancellationToken ct)
    {
        var lowerBound = snapshot.GeneratedAt - RetentionPurgeJob.History;
        var work = await MonthlyFindingReads.ReadAsync(scope, organization.Id, snapshot.PeriodEnd, ct);
        var names = await StaffDirectory.NamesAsync(scope, work.Where(w => w.AssigneeId.HasValue).Select(w => w.AssigneeId!.Value).Distinct().ToArray(), ct);
        return new(await FixesAsync(scope, organization, snapshot, lowerBound, snapshot.PeriodEnd, work, names, ct), contact);
    }
}
