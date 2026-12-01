using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Snapshots of the block reports (v9): a busy and a quiet week of a customer with PCs, Microsoft 365 and backups, and a month built on the
/// approved busy scenario. Synthetic names; every value is fixed so the sample files and tests stay stable.
/// </summary>
internal static class PaperReportFixture
{
    /// <summary>The scenarios pin the wording of v10 (technician, Atera ticket); v11 is tested apart in AutomaticReportTests.</summary>
    public const int Current = 10;
    public static readonly DateTimeOffset WeekEnd = DateTimeOffset.Parse("2026-11-01T23:00:00Z");
    public static readonly DateTimeOffset WeekStart = WeekEnd.AddDays(-7);

    private static Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));

    private static ReportSubject Pc(string name) => new("device", Id(1000 + Math.Abs(string.GetHashCode(name, StringComparison.Ordinal) % 800)).ToString(), name);

    private static readonly string[] Names = ["FJR-PC01", "FJR-PC03", "FJR-PC04", "FJR-PC05", "FJR-PC06", "FJR-PC07", "FJR-PC08", "FJR-PC09", "FJR-PC10", "FJR-PC13"];

    private static ReportDevice Device(string name, DateTimeOffset? last, string state, int n) =>
        new(name, "windows", WeekEnd.AddDays(-300), last, state, Id(n));

    private static ReportMonitoring Fleet(params (string Name, DateTimeOffset? Last, string State)[] silent)
    {
        var devices = new List<ReportDevice>();
        for (var i = 0; i < Names.Length; i++)
        {
            var name = Names[i];
            var match = silent.FirstOrDefault(s => s.Name == name);
            devices.Add(match.Name is null ? Device(name, WeekEnd.AddHours(-(5 + i)), "fresh", 500 + i) : Device(name, match.Last, match.State, 500 + i));
        }
        return new(72, 48, devices);
    }

    private static CoveragePair Row(string name, int n, string check, string? result, bool fresh, DateTimeOffset? at, string? reason = null, string type = "device", string? severity = null) =>
        new(type, type == "volume" ? Id(500 + n) + "/c" : Id(500 + n).ToString(), type == "volume" ? name + " — C:" : name, check, "required", result, severity, reason, at, fresh, fresh, true);

    private static ReportBackups Backups(DateTimeOffset end) => new(end.AddHours(-1), true,
    [
        new("Veeam Agent", "FJR-HV01", "Regnskap daglig", "ok", end.AddHours(-3), "success", 30, true, "ok", "success", end.AddDays(-50)),
        new("Veeam B&R", "FJR-HV01", "Filserver natt", "fail", end.AddDays(-4), "failed", 30, true, null, null, null),
        new("Windows Server Backup", "FJR-DC01", "Systemtilstand", "ok", end.AddHours(-20), "success", 14, null, null, null, null),
    ]);

    private static readonly ReportContact Contact = new("Servicedesk", "400 00 000", "hjelp@vardahei.example");

    public static ReportSnapshot BusyWeek(string language, ReportComposition? composition = null)
    {
        var (start, end) = (WeekStart, WeekEnd);
        var fresh = end.AddHours(-6);
        var pc4 = new ReportSubject("volume", Id(504) + "/c", "FJR-PC04 — C:");
        var pc7 = new ReportSubject("device", Id(505).ToString(), "FJR-PC07");
        var pc5 = new ReportSubject("device", Id(503).ToString(), "FJR-PC05");
        var pc3 = new ReportSubject("device", Id(502).ToString(), "FJR-PC03");
        var pc2 = new ReportSubject("device", Id(510).ToString(), "FJR-PC02");
        var pc6 = new ReportSubject("device", Id(501).ToString(), "FJR-PC06");
        var user = new ReportSubject("user", Id(520).ToString(), "ny.ansatt@fjellstad.example");
        var tenant = new ReportSubject("tenant", Id(521).ToString(), null);
        ReportEvent Opened(int id, string check, ReportSubject s, string severity, int day) => new(Id(id), check, s, "opened", "source_change", severity, start.AddDays(day));
        var events = new List<ReportEvent>
        {
            Opened(10, "WIN-002", pc4, "critical", 2),
            Opened(11, "WIN-007", pc7, "warning", 3),
            Opened(12, "M365-004", tenant, "warning", 4),
            new(Id(13), "WIN-005", pc5, "resolved", "source_change", "critical", start.AddDays(3)),
            new(Id(14), "WIN-004", pc3, "resolved", "source_change", "warning", start.AddDays(2)),
            new(Id(15), "SYS-003", pc3, "resolved", "source_change", "warning", start.AddDays(1)),
            new(Id(16), "WIN-002", pc2, "subject_retired", "manual_action", "critical", start.AddDays(5)),
        };
        var open = new List<ReportOpenFinding>
        {
            new(Id(10), "WIN-002", pc4, "critical", "in_progress", start.AddDays(2), true, "48213"),
            new(Id(11), "WIN-007", pc7, "warning", "new", start.AddDays(3), true),
            new(Id(12), "M365-004", tenant, "warning", "new", start.AddDays(4), true),
            new(Id(17), "SYS-002", pc6, "critical", "new", DateTimeOffset.Parse("2026-09-01T00:00:00Z"), false),
            new(Id(18), "M365-001", user, "warning", "new", DateTimeOffset.Parse("2026-10-24T08:00:00Z"), false, "48390"),
        };
        var decisions = new List<ReportDecision>
        {
            new(Id(19), "WIN-008", new("device", Id(508).ToString(), "FJR-PC13"), "risk_accepted", "Felles kiosk-PC: brukeren «kiosk» må være administrator for kassaprogrammet.", DateTimeOffset.Parse("2027-02-01T00:00:00Z"), "Maja K.", start.AddDays(-30), false),
        };
        var rows = new List<CoveragePair>
        {
            Row("FJR-PC01", 0, "WIN-002", "pass", true, fresh, type: "volume"),
            Row("FJR-PC10", 8, "SYS-003", "unknown", false, fresh, "build_not_in_catalog"),
            Row("FJR-PC09", 7, "WIN-002", "pass", false, end.AddDays(-11), type: "volume"),
            Row("FJR-PC09", 7, "WIN-005", "pass", false, end.AddDays(-11)),
            new("user", Id(600).ToString(), "kari@fjellstad.example", "M365-001", "required", "pass", null, null, end.AddHours(-20), true, true, true),
            new("user", Id(601).ToString(), "ola@fjellstad.example", "M365-001", "required", "pass", null, null, end.AddHours(-20), true, true, true),
        };
        var coverage = new CoverageResult(end, 4, rows.Count, 3, 0, 1, 1, 1, 0, 0, 0, 0.5, 1, 0.2, rows.Count, 3, 0.5, rows);
        return new ReportSnapshot(Current, Id(100), Id(200), "Fjellstad Regnskap AS", "Europe/Oslo", language, "2026-W44", start, end, end.AddHours(7), [4],
            new("active", Id(300), "Fjellstad", "fjellstad.example", true, end.AddHours(-20)), new("completed", null, end.AddHours(-20), []),
            [new("completed", null, 7)], events, open, decisions, [], coverage, false, null, false, Monitoring: Fleet(("FJR-PC09", end.AddDays(-11), "stale")), Backups: Backups(end),
            Composition: composition, Weekly: new([
                new(events[3], "technician", "Ola B."),
                new(events[4], "automatic"),
                new(events[5], "automatic"),
            ], Contact));
    }

    /// <summary>A week where nothing changed: no event, nothing open, nothing unknown, nothing accepted.</summary>
    public static ReportSnapshot QuietWeek(string language)
    {
        var end = WeekEnd;
        var rows = new List<CoveragePair> { Row("FJR-PC01", 0, "WIN-002", "pass", true, end.AddHours(-6), type: "volume") };
        var coverage = new CoverageResult(end, 4, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, rows);
        return new ReportSnapshot(Current, Id(101), Id(201), "Havbris Eiendom AS", "Europe/Oslo", language, "2026-W44", WeekStart, end, end.AddHours(7), [4],
            new("active", Id(301), "Havbris", "havbris.example", true, end.AddHours(-20)), new("completed", null, end.AddHours(-20), []),
            [new("completed", null, 7)], [], [], [], [], coverage, false, null, false, Monitoring: Fleet(), Weekly: new([], Contact));
    }

    /// <summary>The approved busy month with a critical issue found after the month ended and the contact of the service desk.</summary>
    public static ReportSnapshot Month(string language, ReportComposition? composition = null)
    {
        var s = ReadabilityFixture.Month(language, Current);
        var m = s.Monthly!;
        var after = new MonthlyAfter(Id(700), "WIN-002", new("volume", "after/c", "TK-PC07 — C:"), s.PeriodEnd.AddDays(2));
        return s with
        {
            OrganizationName = "Treverk AS",
            Monthly = m with { CriticalAtStart = 3, After = [after], Contact = Contact, Fixes = m.Fixes },
            Composition = composition,
            CommentBy = composition?.Comment is null ? null : "Ingrid Solheim",
        };
    }

    public static ReportComposition AllBlocks() => new(
    [
        new("guide"), new("glance"), new("asks"), new("comment"), new("trend"), new("done"), new("open"), new("held"), new("coverage"), new("daily"),
        new("evidence"), new("limits"), new("appendix"),
    ], "Krypteringen på FJR-PC04 er startet. PC-en må stå på én natt for at den skal bli ferdig, så vi tar kontakt for å avtale en dag.\nHar dere spørsmål, er det bare å ta kontakt.");

    public static ReportComposition Trimmed() => new(
    [
        new("glance"), new("asks"), new("comment"), new("done", new Dictionary<string, string> { ["groups"] = "tech" }),
        new("open", new Dictionary<string, string> { ["which"] = "critical" }), new("limits"),
    ], "Krypteringen på FJR-PC04 er startet. PC-en må stå på én natt for at den skal bli ferdig, så vi tar kontakt for å avtale en dag.");
}
