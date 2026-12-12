using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// A week of a customer with seven PCs where one check is seen from three sides: outdated software was found on all seven PCs, a new check
/// closed it on one, and of the six still open one PC has gone silent. Local administrators came with a change of the checks on every PC and
/// the risk is accepted on two of them. The firewall is in order on the six PCs that answer. Synthetic names and fixed values: the bytes of
/// the report as delivered in v15 are pinned on this snapshot.
/// </summary>
internal static class OneNumberReportFixture
{
    public static readonly DateTimeOffset WeekStart = DateTimeOffset.Parse("2026-11-29T23:00:00Z");
    public static readonly DateTimeOffset WeekEnd = WeekStart.AddDays(7);

    private static Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));

    private static string Name(int pc) => "KV-PC0" + pc;

    private static ReportSubject Pc(int pc) => new("device", Id(100 + pc).ToString(), Name(pc));

    private static ReportSubject Account(int n) => new("user", Id(200 + n).ToString(), $"bruker{n}@kvist.example");

    private static CoveragePair Row(DateTimeOffset end, int pc, string check, string result, string? severity = null)
    {
        // KV-PC07 last answered three days before the end of the week: its answers are not fresh.
        var silent = pc == 7;
        return new("device", Id(100 + pc).ToString(), Name(pc), check, "required", result, severity, null, silent ? end.AddDays(-4) : end.AddHours(-5), !silent, !silent, true);
    }

    public static ReportSnapshot Week(string language, int version = 15) => Sample(language, version, WeekEnd);

    private static ReportSnapshot Sample(string language, int version, DateTimeOffset end)
    {
        var start = end.AddDays(-7);
        var events = new List<ReportEvent>();
        var open = new List<ReportOpenFinding>();
        var rows = new List<CoveragePair>();
        for (var pc = 1; pc <= 7; pc++)
        {
            // Outdated software: found on every PC during the week, closed by a new check on KV-PC06.
            events.Add(new(Id(300 + pc), "WIN-016", Pc(pc), "opened", "source_change", "warning", start.AddDays(1).AddHours(pc)));
            if (pc != 6) open.Add(new(Id(300 + pc), "WIN-016", Pc(pc), "warning", "new", start.AddDays(1).AddHours(pc), true));
            rows.Add(Row(end, pc, "WIN-016", pc == 6 ? "pass" : "fail", pc == 6 ? null : "warning"));
            // Local administrators: opened on every PC by a change of the checks on the first day; the risk is accepted on two PCs.
            open.Add(new(Id(400 + pc), "WIN-008", Pc(pc), "warning", pc is 3 or 4 ? "risk_accepted" : "new", start.AddHours(10), true));
            rows.Add(Row(end, pc, "WIN-008", "fail", "warning"));
            // The firewall is in order wherever the PC answers.
            rows.Add(Row(end, pc, "WIN-005", "pass"));
        }
        events.Add(new(Id(306), "WIN-016", Pc(6), "resolved", "source_change", "warning", start.AddDays(4)));
        events.Add(new(Id(501), "WIN-004", Pc(1), "resolved", "source_change", "warning", start.AddDays(2)));
        open.Add(new(Id(502), "WIN-007", Pc(2), "warning", "new", start.AddDays(-12), false));
        for (var pc = 1; pc <= 7; pc++) rows.Add(Row(end, pc, "WIN-007", pc == 2 ? "fail" : "pass", pc == 2 ? "warning" : null));
        for (var n = 1; n <= 13; n++)
        {
            if (n <= 2) open.Add(new(Id(600 + n), "M365-001", Account(n), "warning", "new", start.AddDays(-25), false));
            rows.Add(new("user", Id(200 + n).ToString(), Account(n).Name, "M365-001", "required", n <= 2 ? "fail" : "pass", n <= 2 ? "warning" : null, null, end.AddHours(-20), true, true, true));
        }
        rows.Add(new("organization", Id(700).ToString(), "Kvist Elektro AS", "SYS-004", "required", "fail", "warning", null, end.AddHours(-2), true, true, true));
        open.Add(new(Id(700), "SYS-004", new("organization", Id(700).ToString(), "Kvist Elektro AS"), "warning", "new", start.AddDays(-25), false));
        var decisions = new[] { 3, 4 }.Select(pc => new ReportDecision(Id(400 + pc), "WIN-008", Pc(pc), "risk_accepted",
            "Brukeren trenger administratorrettigheter til fagprogrammet.", DateTimeOffset.Parse("2027-06-01T00:00:00Z"), "Maja K.", start.AddDays(3), true)).ToList();
        var devices = Enumerable.Range(1, 7).Select(pc => new ReportDevice(Name(pc), "windows", end.AddDays(-200), pc == 7 ? end.AddDays(-4) : end.AddHours(-5),
            pc == 7 ? "stale" : "fresh", Id(100 + pc))).ToList();
        var freshFail = rows.Count(r => r is { Fresh: true, Result: "fail" });
        var freshPass = rows.Count(r => r is { Fresh: true, Result: "pass" });
        var stale = rows.Count - freshFail - freshPass;
        var coverage = new CoverageResult(end, 3, rows.Count, freshPass, freshFail, stale, 0, 0, 0, 0, 0, 0.9, 0.5, 0.1, rows.Count, rows.Count - stale, 0.9, rows);
        return new ReportSnapshot(version, Id(1), Id(2), "Kvist Elektro AS", "Europe/Oslo", language, "2026-W49", start, end, end.AddHours(7), [3],
            new("active", Id(3), "Kvist", "kvist.example", true, end.AddHours(-20)), new("completed", null, end.AddHours(-20), []),
            [new("completed", null, 7)], events, open, decisions, [], coverage, false, null, false, Monitoring: new(72, 48, devices),
            Weekly: new([new(events.Single(e => e.FindingId == Id(306) && e.EventType == "resolved"), "unattributed"),
                new(events.Single(e => e.FindingId == Id(501)), "automatic")], new("Servicedesk", "400 00 000", "hjelp@vardahei.example")),
            AgentCoverage: new ReportAgentCoverage(11, 4, end.AddHours(-2)));
    }

    /// <summary>The same facts as a monthly report: its open issues and its list of checks are built by the same code.</summary>
    public static ReportSnapshot Month(string language, int version = 15)
    {
        // Historic digests pin the original week-shaped sample. Show a whole calendar month in new examples.
        var week = version < 18 ? Week(language, version) : Sample(language, version, DateTimeOffset.Parse("2026-11-30T23:00:00Z"));
        if (version >= 18)
        {
            week = week with { PeriodStart = DateTimeOffset.Parse("2026-10-31T23:00:00Z"), IsoWeek = "2026-11" };
        }
        return week with
        {
            Kind = "monthly", Weekly = null,
            Monthly = new MonthlyReportData([], [new(new DateOnly(2026, 11, 30), week.Coverage)], week.Weekly!.Fixes, [], [], 0, 0, new DateOnly(2026, 11, 30), week.Weekly.Contact, 0, []),
        };
    }
}
