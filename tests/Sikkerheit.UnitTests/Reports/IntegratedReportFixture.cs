using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Snapshot v7 clients as they exist on the test VPS: one with PCs only (two Windows, two Macs, one Mac silent for nine days) and
/// one with Microsoft 365 only. Synthetic names and numbers.
/// </summary>
internal static class IntegratedReportFixture
{
    /// <summary>The newest layout these clients were built for; reports delivered as v7 and v8 are rendered with it from their snapshots.</summary>
    public const int LayoutVersion = 8;

    public static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-04T22:00:00Z");
    public static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-10-11T22:00:00Z");

    private static Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));

    public static ReportDevice Pc(string name, string platform, TimeSpan? age, string? state = null) =>
        new(name, platform, End.AddDays(-60), age is { } a ? End - a : null,
            state ?? (age is null ? "none" : age.Value < TimeSpan.FromHours(72) ? "fresh" : "stale"));

    public static IReadOnlyList<ReportDevice> Fleet => [
        Pc("KONTOR-PC1", "windows", TimeSpan.FromHours(5)),
        Pc("KONTOR-PC2", "windows", TimeSpan.FromHours(20)),
        Pc("KONTOR-MAC1", "macos", TimeSpan.FromHours(30)),
        Pc("KONTOR-MAC2", "macos", TimeSpan.FromDays(9)),
    ];

    public static ReportSnapshot PcOnlyWeek(string language)
    {
        ReportSubject Device(int n, string name) => new("device", Id(n).ToString(), name);
        var pc1 = Device(1, "KONTOR-PC1");
        var pc2 = Device(2, "KONTOR-PC2");
        var mac1 = Device(3, "KONTOR-MAC1");
        var mac2 = Device(4, "KONTOR-MAC2");
        var rows = new List<CoveragePair>
        {
            new("volume", pc1.Key + "/c", "C:", "WIN-002", "required", "pass", null, null, End.AddHours(-5), true, true, true),
            new("device", pc1.Key, pc1.Name, "WIN-007", "required", "fail", "warning", null, End.AddHours(-5), true, true, true),
            new("volume", pc2.Key + "/c", "C:", "WIN-002", "required", "pass", null, null, End.AddHours(-20), true, true, true),
            new("device", mac1.Key, mac1.Name, "MAC-002", "required", "pass", null, null, End.AddHours(-30), true, true, true),
            new("device", mac2.Key, mac2.Name, "MAC-002", "required", "pass", null, null, End.AddDays(-9), false, false, true),
        };
        var coverage = new CoverageResult(End, 3, 5, 3, 1, 1, 0, 0, 2, 0, 0, 0.8, 0.75, 0.2, 5, 4, 0.8, rows);
        var fixedId = Id(20);
        return new ReportSnapshot(LayoutVersion, Id(100), Id(200), "Kontor AS", "Europe/Oslo", language, "2026-W41",
            Start, End, End.AddHours(7), [3], new ReportConnection("not_connected", null, null, null, null, null), null, [],
            [
                new ReportEvent(Id(21), "WIN-007", pc1, "opened", "source_change", "warning", Start.AddDays(3)),
                new ReportEvent(fixedId, "WIN-002", new("volume", pc2.Key + "/c", "KONTOR-PC2 — C:"), "resolved", "source_change",
                    "critical", Start.AddDays(1)),
            ],
            [new ReportOpenFinding(Id(21), "WIN-007", pc1, "warning", "new", Start.AddDays(3), true)],
            [], [], coverage, false,
            [
                new("WIN-018", pc1, End.AddHours(-5), "Låseinnstillingene vises til informasjon.", [new("UAC", "Ja")]),
                new("MAC-006", mac1, End.AddHours(-30), "Oppdateringsinnstillinger vises til informasjon."),
            ], null, Monitoring: new(72, 48, Fleet));
    }

    public static ReportSnapshot CloudOnlyWeek(string language)
    {
        var tenant = new ReportSubject("tenant", Id(50).ToString(), null);
        var users = Enumerable.Range(0, 5).Select(i => new ReportSubject("user", Id(60 + i).ToString(), $"user{i}@fjord.example")).ToArray();
        var rows = users.Select((u, i) => new CoveragePair("user", u.Key, u.Name, "M365-001", "required", i == 4 ? "fail" : "pass",
                i == 4 ? "warning" : null, null, End.AddHours(-4), true, true, true))
            .Concat(users.Take(2).Select(u => new CoveragePair("user", u.Key, u.Name, "M365-002", "required", "pass", null, null,
                End.AddHours(-4), true, true, true)))
            .Append(new CoveragePair("tenant", tenant.Key, null, "M365-003", "required", "pass", null, null, End.AddHours(-4), true, true, true))
            .ToList();
        var coverage = new CoverageResult(End, 2, 8, 7, 1, 0, 0, 0, 1, 0, 0, 1, 0.875, 0, 8, 8, 1, rows);
        return new ReportSnapshot(LayoutVersion, Id(101), Id(201), "Fjord AS", "Europe/Oslo", language, "2026-W41",
            Start, End, End.AddHours(7), [2],
            new ReportConnection("active", Id(300), "Fjord AS", "fjord.example", true, End.AddHours(-4)),
            new ReportLastRun("completed", null, End.AddHours(-4),
                Catalog.GraphModules.Select(m => new ReportModule(m, "available")).ToList()),
            [new ReportRunCount("completed", null, 7)],
            [
                new ReportEvent(Id(70), "M365-001", users[4], "opened", "source_change", "warning", Start.AddDays(2)),
                new ReportEvent(Id(71), "M365-001", users[3], "resolved", "source_change", "warning", Start.AddDays(1)),
            ],
            [new ReportOpenFinding(Id(70), "M365-001", users[4], "warning", "new", Start.AddDays(2), true)],
            [], [], coverage, false,
            [new("M365-004", tenant, End.AddHours(-4), "Eldre autentisering vises til informasjon.")], false,
            Monitoring: new(72, 48, []));
    }

    /// <summary>The approved monthly scenario reduced to a client with PCs only; one Mac has been silent for ten days.</summary>
    public static ReportSnapshot PcOnlyMonth(string language, IReadOnlyList<ReportDevice>? devices = null)
    {
        var s = MonthlyReportFixture.Snapshot("rolig", language);
        var m = s.Monthly!;
        bool Cloud(string check) => check.StartsWith("M365-", StringComparison.Ordinal);
        var end = s.PeriodEnd;
        devices ??= [
            new("KONTOR-PC1", "windows", end.AddDays(-90), end.AddHours(-6), "fresh"),
            new("KONTOR-PC2", "windows", end.AddDays(-90), end.AddHours(-30), "fresh"),
            new("KONTOR-MAC1", "macos", end.AddDays(-90), end.AddHours(-12), "fresh"),
            new("KONTOR-MAC2", "macos", end.AddDays(-90), end.AddDays(-10), "stale"),
        ];
        return s with
        {
            SnapshotVersion = LayoutVersion,
            OrganizationName = "Kontor AS",
            Events = s.Events.Where(e => !Cloud(e.CheckId)).ToArray(),
            OpenAtEnd = s.OpenAtEnd.Where(o => !Cloud(o.CheckId)).ToArray(),
            Coverage = s.Coverage with { Rows = s.Coverage.Rows.Where(r => !Cloud(r.CheckId)).ToArray() },
            Monitoring = new(72, 48, devices),
            Monthly = m with
            {
                Fixes = m.Fixes.Where(f => !Cloud(f.Event.CheckId)).ToArray(),
                Grid = m.Grid.Where(g => g.Family is not ("mfa_required" or "user_mfa" or "admin_mfa" or "other_m365")).ToArray(),
                Days = m.Days.Select(d => d with { Runs = [], Users = 0 }).ToArray(),
            },
        };
    }

    /// <summary>
    /// The busiest page 1: the approved «travel» month (Windows 10 PCs waiting for an answer) with both sources and nine PCs, three
    /// of them silent for more than a week. Checks that the client sheets still fit their A4 pages.
    /// </summary>
    public static ReportSnapshot BusyMonth(string language)
    {
        var s = MonthlyReportFixture.Snapshot("travel", language);
        var end = s.PeriodEnd;
        var devices = Enumerable.Range(1, 6).Select(i => new ReportDevice($"TK-PC{i:00}", "windows", end.AddDays(-200), end.AddHours(-i), "fresh"))
            .Concat([
                new ReportDevice("TK-PC07", "windows", end.AddDays(-200), end.AddDays(-9), "stale"),
                new ReportDevice("TK-MAC01", "macos", end.AddDays(-200), end.AddDays(-21), "dormant"),
                new ReportDevice("TK-MAC02", "macos", end.AddDays(-12), null, "none"),
            ]).ToArray();
        return s with
        {
            SnapshotVersion = LayoutVersion,
            Connection = new("active", Id(300), "Travel AS", "travel.example", true, end.AddHours(-5)),
            Monitoring = new(72, 48, devices),
        };
    }

    /// <summary>The approved monthly scenario reduced to a client with Microsoft 365 only.</summary>
    public static ReportSnapshot CloudOnlyMonth(string language, string status = "active")
    {
        var s = MonthlyReportFixture.Snapshot("rolig", language);
        var m = s.Monthly!;
        bool Cloud(string check) => check.StartsWith("M365-", StringComparison.Ordinal);
        return s with
        {
            SnapshotVersion = LayoutVersion,
            OrganizationName = "Fjord AS",
            Connection = new(status, Id(300), "Fjord AS", "fjord.example", true, s.PeriodEnd.AddHours(-5)),
            Events = s.Events.Where(e => Cloud(e.CheckId)).ToArray(),
            OpenAtEnd = s.OpenAtEnd.Where(o => Cloud(o.CheckId)).ToArray(),
            Coverage = s.Coverage with { Rows = s.Coverage.Rows.Where(r => Cloud(r.CheckId)).ToArray() },
            Monitoring = new(72, 48, []),
            Monthly = m with
            {
                Fixes = m.Fixes.Where(f => Cloud(f.Event.CheckId)).ToArray(),
                Grid = m.Grid.Where(g => g.Family is "mfa_required" or "user_mfa" or "admin_mfa" or "other_m365").ToArray(),
                Days = m.Days.Select(d => d with { Devices = 0, FreshDevices = 0 }).ToArray(),
            },
        };
    }
}
