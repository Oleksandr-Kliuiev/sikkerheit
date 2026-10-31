using System.Text.Json;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>Frozen data from Claude's approved v3 scenarios, not a second invented report design.</summary>
internal static class MonthlyReportFixture
{
    private static DateTimeOffset Instant(int day) => DateTimeOffset.UnixEpoch.AddDays(day);

    public static ReportSnapshot Snapshot(string scenario = "travel", string language = "en")
    {
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoPaths.Root,
            "tests/Sikkerheit.UnitTests/Reports/Fixtures/claude-monthly.json")));
        var data = json.RootElement.GetProperty(scenario);
        var source = data.GetProperty("scenario");
        var start = DateTimeOffset.Parse("2026-09-30T22:00:00Z");
        var end = DateTimeOffset.Parse("2026-10-31T23:00:00Z");
        var events = new List<ReportEvent>();
        var open = new List<ReportOpenFinding>();
        var fixes = new List<MonthlyFix>();
        var index = 0;
        foreach (var f in source.GetProperty("findings").EnumerateArray())
        {
            var id = Guid.Parse("00000000-0000-4000-8000-" + (++index).ToString("000000000000"));
            var check = f.GetProperty("check").GetString()!;
            var subject = new ReportSubject(check.StartsWith("M365", StringComparison.Ordinal) ? "user" : "device",
                "synthetic-" + index, check.StartsWith("M365", StringComparison.Ordinal) ? "person@example.test" : f.GetProperty("subject").GetString());
            var opened = Instant(f.GetProperty("opened").GetInt32()).AddHours(12);
            var severity = f.GetProperty("sev").GetString() == "crit" ? "critical" : "warning";
            if (opened >= start) events.Add(new(id, check, subject, "opened", "source_change", severity, opened));
            if (f.GetProperty("closed").ValueKind == JsonValueKind.Null)
            {
                open.Add(new(id, check, subject, severity, f.GetProperty("state").GetString()!, opened, opened >= start));
                continue;
            }
            var closed = Instant(f.GetProperty("closed").GetInt32()).AddHours(12);
            if (closed < start || closed >= end) continue;
            var how = f.GetProperty("how").GetString();
            var ev = new ReportEvent(id, check, subject, how == "retired" ? "subject_retired" : "resolved",
                how == "retired" ? "manual_action" : "source_change", severity, closed);
            events.Add(ev);
            if (how != "retired") fixes.Add(new(ev, how == "tech" ? "technician" : "automatic"));
        }
        var coverage = new CoverageResult(end, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1,
            [new("device", "pc", "LAB-PC", "WIN-002", "required", "pass", null, null, end.AddHours(-1), true, true, true)]);
        var pcs = source.GetProperty("pcs").GetInt32();
        var missing = source.GetProperty("missing").GetArrayLength();
        var rows = Enumerable.Range(0, pcs).Select(i => new CoveragePair("device", "pc-" + i, "LAB-PC-" + i,
            "WIN-002", "required", "pass", null, null, end.AddHours(-1), i >= missing, true, true)).ToList();
        rows.AddRange(Enumerable.Range(0, source.GetProperty("users").GetInt32()).Select(i => new CoveragePair(
            "user", "user-" + i, "person@example.test", "M365-001", "required", "pass", null, null, end.AddHours(-1), true, true, true)));
        coverage = coverage with { Rows = rows };
        var partialDays = source.GetProperty("m365").GetProperty("partial").EnumerateArray().Select(v => v.GetInt32()).ToHashSet();
        var completedCount = source.GetProperty("m365").GetProperty("completed").GetInt32();
        var days = Enumerable.Range(1, 31).Select(day => new MonthlyDay(new(2026, 10, day), coverage,
            partialDays.Contains((int)(new DateTimeOffset(2026, 10, day, 0, 0, 0, TimeSpan.Zero) - DateTimeOffset.UnixEpoch).TotalDays)
                ? [new("partial", null, 1)] : day <= completedCount ? [new("completed", null, 1)] : [])).ToArray();
        var grid = data.GetProperty("rows").EnumerateArray().Select(r =>
        {
            var checks = r.GetProperty("checks").EnumerateArray().Select(c => c.GetString()!).ToArray();
            var family = MonthlyReport.Families.FirstOrDefault(f => f.Value.Intersect(checks, StringComparer.Ordinal).Any()).Key
                ?? (checks.Any(c => c.StartsWith("M365", StringComparison.Ordinal)) ? "other_m365" : "other_pc");
            return new MonthlyGridRow(family, checks, r.GetProperty("cells").EnumerateArray()
                .Select(c => c.GetString() == "partial" ? "unknown" : c.GetString()!).ToArray(),
                DateOnly.FromDateTime(Instant(r.GetProperty("since").GetInt32()).DateTime), false);
        }).ToArray();
        var weeks = data.GetProperty("weeks").EnumerateArray().Select(w => new MonthlyWeek(
            "2026-W" + w.GetProperty("n").GetInt32(), Instant(w.GetProperty("start").GetInt32()),
            Instant(w.GetProperty("end").GetInt32()).AddDays(1), w.GetProperty("partial").GetBoolean(),
            w.GetProperty("crit").GetInt32(), w.GetProperty("warn").GetInt32(), w.GetProperty("opened").GetInt32(), w.GetProperty("fixed").GetInt32())).ToArray();
        var expected = data.GetProperty("expected");
        var monthly = new MonthlyReportData(weeks, days, fixes, grid, [], expected.GetProperty("startOpen").GetInt32(),
            expected.GetProperty("closedOther").GetInt32(), new(2026, 8, 1), null);
        return new(3, Guid.Parse("00000000-0000-4000-8000-000000000100"), Guid.Parse("00000000-0000-4000-8000-000000000200"),
            source.GetProperty("org").GetString()!, "Europe/Oslo", language, "2026-10", start, end, end.AddHours(8), [1],
            new("not_connected", null, null, null, null, null), null, [], events, open, [], [], coverage, false, [], false, "monthly", monthly);
    }
}
