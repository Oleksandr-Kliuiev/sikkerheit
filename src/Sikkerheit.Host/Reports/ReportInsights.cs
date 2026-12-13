using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Reports;

public sealed record PreviousChanges(int NewFindings, int ConfirmedFixes);
public sealed record MonthPosition(int MonthsAgo, DateOnly Month, int? Critical, int? Warning, bool? Complete);
public sealed record ReturningIssue(string CheckId, int Count, int StillOpen, DateTimeOffset? OldestOpen);
public sealed record ReportInsights(PreviousChanges? Previous, IReadOnlyList<MonthPosition> History,
    IReadOnlyList<ReturningIssue> Returned, int Drives, int Batteries)
{
    // Compare immutable ready summaries, never current findings projected into a past month.
    internal static async Task<ReportInsights> ReadAsync(DbScope scope, ReportSnapshot snapshot, CancellationToken ct)
    {
        var periods = Periods(snapshot);
        var start = periods[^1].Start;
        var rows = await scope.Db.Reports.AsNoTracking()
            .Where(r => r.OrganizationId == snapshot.OrganizationId && r.Kind == snapshot.Kind
                && r.Format == "html" && r.Timezone == snapshot.Timezone && r.State == "ready"
                && r.PeriodStart >= start && r.PeriodEnd <= snapshot.PeriodStart)
            .OrderByDescending(r => r.Language == snapshot.Language).ThenByDescending(r => r.Version)
            .ThenByDescending(r => r.CreatedAt).ThenBy(r => r.Id)
            .Select(r => new { r.PeriodStart, r.PeriodEnd, r.Summary }).ToListAsync(ct);
        var summaries = periods.Select(p => rows.FirstOrDefault(r => r.PeriodStart == p.Start && r.PeriodEnd == p.End)?.Summary).ToArray();
        return Create(snapshot, summaries);
    }

    internal static (DateTimeOffset Start, DateTimeOffset End)[] Periods(ReportSnapshot s)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById(s.Timezone);
        if (s.Kind == "weekly")
        {
            var (year, week) = ReportPeriod.WeekOf(zone, s.PeriodStart.AddTicks(-1));
            return [ReportPeriod.Week(zone, year, week)];
        }
        var local = TimeZoneInfo.ConvertTime(s.PeriodStart, zone).Date;
        return Enumerable.Range(1, 12).Select(i => local.AddMonths(-i))
            .Select(m => ReportPeriod.Month(zone, m.Year, m.Month)).ToArray();
    }

    private static int? Count(JsonElement root, string key) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt32(out var n) && n >= 0 ? n : null;

    internal static ReportInsights Create(ReportSnapshot s, IReadOnlyList<string?> summaries)
    {
        var history = new List<MonthPosition>();
        var month = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(s.PeriodStart, TimeZoneInfo.FindSystemTimeZoneById(s.Timezone)).Date);
        PreviousChanges? previous = null;
        for (var i = 1; i <= (s.Kind == "monthly" ? 12 : 1); i++)
        {
            // Project only comparable numbers. An absent field in a legacy summary is not a zero.
            using var document = JsonDocument.Parse(summaries.ElementAtOrDefault(i - 1) ?? "null");
            var root = document.RootElement;
            if (i == 1 && root.ValueKind == JsonValueKind.Object && root.TryGetProperty("period", out var period)
                && (s.SnapshotVersion < ReportOutcomes.Version || Count(period, "returnedFindings") is not null)
                && Count(period, "newFindings") is int opened && Count(period, "confirmedFixes") is int fixes)
                previous = new(opened, fixes);
            if (s.Kind != "monthly") break;
            bool? complete = Count(root, "requiredPairs") is > 0 and int pairs && Count(root, "freshPairs") is int fresh
                ? fresh == pairs : null;
            history.Add(new(i, month.AddMonths(-i), Count(root, "openCritical"), Count(root, "openWarning"), complete));
        }

        var current = s.OpenAtEnd.ToDictionary(o => o.FindingId);
        var returned = s.Events.Where(e => e is { EventType: "reopened", Cause: "source_change" })
            .DistinctBy(e => e.FindingId).GroupBy(e => e.CheckId).Select(group =>
            {
                var remaining = group.Where(e => current.ContainsKey(e.FindingId)).Select(e => current[e.FindingId]).ToArray();
                return new ReturningIssue(group.Key, group.Count(), remaining.Length, remaining.Min(o => (DateTimeOffset?)o.OpenedAt));
            }).OrderByDescending(r => r.StillOpen).ThenByDescending(r => r.Count).ThenBy(r => r.CheckId, StringComparer.Ordinal).ToArray();
        var failures = s.Coverage.Rows.Where(r => r is { ActiveAtEnd: true, Category: "required", Fresh: true, Result: "fail" })
            .Select(r => (r.SubjectType, r.SubjectKey, r.CheckId)).ToHashSet();
        var hardware = s.OpenAtEnd.Where(o => failures.Contains((o.Subject.Type, o.Subject.Key, o.CheckId))
            && (s.Kind == "monthly" || o.NewInPeriod)).ToArray();
        int Devices(string windows, string mac) => hardware.Where(o => o.CheckId == windows || o.CheckId == mac)
            .Select(o => (o.Subject.Type, o.Subject.Key)).Distinct().Count();
        return new(previous, history, returned, Devices("WIN-026", "MAC-011"), Devices("WIN-027", "MAC-012"));
    }
}
