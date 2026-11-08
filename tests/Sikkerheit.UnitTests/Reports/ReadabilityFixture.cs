using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// A PC client in the shape the readability changes of v9 address: a stale, a dormant and a never-reporting PC, eleven checks the
/// agent does not support on two PCs, an old SYS-001 answer next to a silent PC, fixes, other closures and weeks without data.
/// Synthetic names; every value is fixed so a rendering can be pinned. The explanations and fact labels are stored texts, as the
/// builder saves them, not lookups.
/// </summary>
internal static class ReadabilityFixture
{
    public static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-18T22:00:00Z");
    public static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-10-25T23:00:00Z");

    private static Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));

    private static string L(string language, string nb, string nn, string en) => language switch { "nn" => nn, "en" => en, _ => nb };

    public static readonly string[] Unsupported = ["WIN-015", "WIN-016", "WIN-017", "WIN-018", "WIN-019", "WIN-020", "WIN-021", "WIN-022",
        "WIN-023", "WIN-024", "WIN-025"];

    private static ReportSubject Pc(int n, string name) => new("device", Id(n).ToString(), name);

    /// <summary>The stored explanation of a value the agent does not support (WindowsTexts win.unavailable.unsupported).</summary>
    public static string UnsupportedText(string language) => L(language, "Verdien støttes ikke av agenten på denne maskinen.",
        "Verdien blir ikkje støtta av agenten på denne maskina.", "The agent does not support this value on this computer.");

    public static string AntivirusText(string language) => L(language, "Et godkjent antivirusprogram er aktivt.",
        "Eit godkjent antivirusprogram er aktivt.", "An approved antivirus is active.");

    /// <summary>The stored SYS-001 answer «inside the window» (WindowsTexts sys-001.fresh).</summary>
    public static string FreshAgentText(string language) => L(language, "Siste fullstendige innsamling er innenfor vinduet.",
        "Siste fullstendige innsamling er innanfor vindauget.", "The last full scan is inside the window.");

    /// <summary>The fact the builder stores when the observation has no facts (NativeReportTexts fact.unavailable).</summary>
    public static ReportFact[] NoFacts(string language) => [new(L(language, "Lagrede fakta er ikke tilgjengelige", "Lagra fakta er ikkje tilgjengelege",
        "Saved facts are unavailable"), L(language, "Ukjent", "Ukjend", "Unknown"))];

    public static ReportSnapshot Week(string language, int version, DateTimeOffset? periodEnd = null)
    {
        var end = periodEnd ?? End;
        var start = end.AddDays(-7);
        var pc1 = Pc(1, "TK-PC01");
        var pc2 = Pc(2, "TK-PC02");
        var pc3 = Pc(3, "TK-PC03");
        var pc4 = Pc(4, "TK-PC04");
        var mac = Pc(5, "TK-MAC01");
        var pc5 = Pc(6, "TK-PC05");
        CoveragePair Required(ReportSubject s, string check, string? result, bool fresh, DateTimeOffset? at, string? severity = null,
            string? reason = null, bool volume = false) =>
            new(volume ? "volume" : "device", volume ? s.Key + "/c" : s.Key, volume ? "C:" : s.Name, check, "required", result, severity,
                reason, at, fresh, fresh, true);
        CoveragePair Info(ReportSubject s, string check, DateTimeOffset at, string? reason = null) =>
            new("device", s.Key, s.Name, check, "informational", reason is null ? null : "unknown", null, reason, at, false, false, true);
        var recent = end.AddHours(-3);
        var rows = new List<CoveragePair>
        {
            Required(pc1, "WIN-002", "pass", true, recent, volume: true), Required(pc1, "WIN-005", "pass", true, recent),
            Required(pc1, "SYS-003", "unknown", false, recent, reason: "build_not_in_catalog"),
            Required(pc2, "WIN-002", "pass", true, recent, volume: true), Required(pc2, "WIN-005", "pass", true, recent),
            Required(pc2, "SYS-003", "unknown", false, recent, reason: "build_not_in_catalog"),
            Required(pc3, "WIN-002", "pass", true, end.AddHours(-20), volume: true), Required(pc3, "WIN-005", "pass", true, end.AddHours(-20)),
            Required(pc3, "WIN-007", "fail", true, end.AddHours(-20), "warning"),
            Required(pc4, "WIN-002", "pass", false, end.AddDays(-4), volume: true), Required(pc4, "WIN-005", "pass", false, end.AddDays(-4)),
            Required(mac, "MAC-002", "pass", false, end.AddDays(-21)),
            Required(pc5, "WIN-002", null, false, null, volume: true),
            Info(pc1, "WIN-003", recent), Info(pc2, "WIN-003", recent),
            Info(pc1, "WIN-010", recent, "applicability_input_missing"), Info(pc2, "WIN-010", recent, "applicability_input_missing"),
            Info(pc3, "WIN-019", end.AddHours(-20)),
        };
        rows.AddRange(Unsupported.SelectMany(check => new[] { Info(pc1, check, recent, "unsupported"), Info(pc2, check, recent, "unsupported") }));
        rows.AddRange(new[] { pc1, pc2, pc3, pc4, mac }.Select(s => Info(s, "SYS-001", end.AddHours(-1))));
        var coverage = new CoverageResult(end, 4, 12, 6, 1, 2, 2, 1, 32, 0, 2, 7 / 12d, 6 / 7d, 2 / 12d, 12, 10, 10 / 12d, rows,
            DormantDevices: 1, NoPresenceDevices: 1);
        var unsupported = UnsupportedText(language);
        var noFacts = NoFacts(language);
        ReportFact[] antivirus = [new(L(language, "Registrerte produkter", "Registrerte produkt", "Recorded products"), "Microsoft Defender Antivirus: " + L(language, "På", "På", "On")),
            new(L(language, "Sanntidsbeskyttelse", "Sanntidsvern", "Real-time protection"), L(language, "Ja", "Ja", "Yes"))];
        ReportFact[] join = [new(L(language, "Tilknytningstype", "Tilknytingstype", "Join type"), "Microsoft Entra")];
        var fresh = FreshAgentText(language);
        var stale = L(language, "Siste fullstendige innsamling er eldre enn vinduet, eller mangler.",
            "Siste fullstendige innsamling er eldre enn vindauget, eller manglar.", "The last full scan is older than the window, or missing.");
        var information = new List<ReportInformation>
        {
            new("WIN-003", pc1, recent, AntivirusText(language), antivirus),
            new("WIN-003", pc2, recent, AntivirusText(language), antivirus),
            new("WIN-010", pc1, recent, L(language, "Policyen oppgir ikke forventet tenant.", "Policyen oppgir ikkje venta tenant.", "The policy does not name the expected tenant."), join),
            new("WIN-010", pc2, recent, L(language, "Policyen oppgir ikke forventet tenant.", "Policyen oppgir ikkje venta tenant.", "The policy does not name the expected tenant."), join),
            new("WIN-019", pc3, end.AddHours(-20), L(language, "Underkategoriene for sikkerhetslogging er registrert.", "Underkategoriane for tryggleikslogging er registrerte.",
                "The security audit subcategories are recorded."), [new(version >= 9
                    ? L(language, "Underkategorier for sikkerhetslogging", "Underkategoriar for tryggleikslogging", "Audit subcategories")
                    : L(language, "Revisjonskategorier", "Revisjonskategoriar", "Audit subcategories"), "12")]),
            new("SYS-001", pc1, end.AddHours(-1), fresh), new("SYS-001", pc2, end.AddHours(-1), fresh), new("SYS-001", pc3, end.AddHours(-1), fresh),
            // The latest SYS-001 answer of a PC that went silent can be older than the period: it still says «inside the window».
            new("SYS-001", pc4, end.AddDays(-4), fresh), new("SYS-001", mac, end.AddDays(-21), stale),
        };
        information.AddRange(Unsupported.SelectMany(check => new[] { new ReportInformation(check, pc1, recent, unsupported, noFacts),
            new ReportInformation(check, pc2, recent, unsupported, noFacts) }));
        var unavailable = new List<ReportUnavailable>
        {
            new("SYS-003", "build_not_in_catalog", 2), new("WIN-002", null, 1), new("WIN-010", "applicability_input_missing", 2),
        };
        unavailable.AddRange(Unsupported.Select(check => new ReportUnavailable(check, "unsupported", 2)));
        var oldPc = new ReportSubject("device", Id(7).ToString(), "GAMMEL-PC");
        ReportEvent[] events =
        [
            new(Id(20), "WIN-007", pc3, "opened", "source_change", "warning", start.AddDays(2)),
            new(Id(21), "WIN-002", new("volume", pc2.Key + "/c", "TK-PC02 — C:"), "resolved", "source_change", "critical", start.AddDays(1)),
            new(Id(22), "WIN-004", pc1, "resolved", "source_change", "warning", start.AddDays(3)),
            new(Id(23), "WIN-009", pc3, "policy_changed", "policy_change", "warning", start.AddDays(4)),
            new(Id(24), "WIN-002", new("volume", oldPc.Key + "/c", "GAMMEL-PC — C:"), "subject_retired", "manual_action", "critical", start.AddDays(5)),
            new(Id(25), "WIN-008", pc1, "opened", "rule_change", "warning", start.AddDays(5)),
        ];
        ReportOpenFinding[] open =
        [
            new(Id(20), "WIN-007", pc3, "warning", "new", start.AddDays(2), true),
            new(Id(25), "WIN-008", pc1, "warning", "new", start.AddDays(5), true),
            new(Id(26), "SYS-002", pc4, "critical", "in_progress", start.AddDays(-40), false),
        ];
        ReportDevice Device(string name, string platform, DateTimeOffset? last, string state, int enrolledDays = 200) =>
            new(name, platform, end.AddDays(-enrolledDays), last, state);
        var devices = new ReportMonitoring(72, 48,
        [
            Device("TK-PC01", "windows", recent, "fresh"), Device("TK-PC02", "windows", recent, "fresh"),
            Device("TK-PC03", "windows", end.AddHours(-20), "fresh"), Device("TK-PC04", "windows", end.AddDays(-4), "stale"),
            Device("TK-PC05", "windows", null, "none", 10), Device("TK-MAC01", "macos", end.AddDays(-21), "dormant"),
        ]);
        var backups = new ReportBackups(end.AddHours(-2), true,
        [
            new("Veeam B&R", "TK-HV01", "daily-vms", "ok", end.AddHours(-6), "success", 30, true, "ok", "success", end.AddDays(-20)),
            new("Windows Server Backup", "TK-DC01", "scheduled", "fail", end.AddDays(-4), "failed", 14, null, null, null, null),
        ]);
        return new ReportSnapshot(version, Id(100), Id(200), "Treverk AS", "Europe/Oslo", language, "2026-W43", start, end,
            end.AddHours(7), [4], new ReportConnection("not_connected", null, null, null, null, null), null, [], events, open, [],
            unavailable, coverage, false, information, null, Monitoring: devices, Backups: backups);
    }

    /// <summary>The approved busy month with the same PCs, weeks before the start of the service and the technical rows above.</summary>
    public static ReportSnapshot Month(string language, int version)
    {
        var s = MonthlyReportFixture.Snapshot("travel", language);
        var week = Week(language, version, s.PeriodEnd);
        var m = s.Monthly!;
        // The service started with week 36: the three weeks before it have no data, and the history starts there too.
        var trend = m.Trend.Select((w, i) => i < 3 ? w with { Critical = 0, Warning = 0, Opened = 0, Verified = 0, Observed = false } : w).ToArray();
        var from = DateOnly.FromDateTime(trend[3].Start.UtcDateTime);
        return s with
        {
            SnapshotVersion = version,
            Connection = new("active", Id(300), "Travel AS", "travel.example", true, s.PeriodEnd.AddHours(-5)),
            InformationalChecks = week.InformationalChecks,
            Unavailable = week.Unavailable,
            Coverage = week.Coverage,
            Monitoring = week.Monitoring,
            Backups = week.Backups,
            Monthly = m with
            {
                Trend = trend, HistoryFrom = from,
                Grid = m.Grid.Select(g => g.Since < from ? g with { Since = from, SinceTruncated = true } : g).ToArray(),
            },
        };
    }
}
