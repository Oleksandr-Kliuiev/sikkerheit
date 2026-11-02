using System.Security.Cryptography;
using System.Text;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Ready reports are immutable: a lost file is rendered again from its stored snapshot. Snapshots older than the integration-aware
/// layout (v7) must keep their original bytes. The digests were taken from the renderer before v7.
/// </summary>
public sealed class LegacyReportRenderingTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-04T22:00:00Z");
    private static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-10-11T22:00:00Z");

    private static Guid Id(int n) => Guid.Parse("00000000-0000-4000-8000-" + n.ToString("000000000000"));

    /// <summary>A busy Microsoft 365 week with every technical section, findings, decisions and informational rows.</summary>
    internal static ReportSnapshot ConnectedWeek(string language, int version = 6)
    {
        var user = new ReportSubject("user", Id(1).ToString(), "kari@fjord.example");
        var tenant = new ReportSubject("tenant", Id(2).ToString(), null);
        var pc = new ReportSubject("device", Id(3).ToString(), "FJORD-PC1");
        var finding = Id(10);
        var rows = new List<CoveragePair>
        {
            new("user", user.Key, user.Name, "M365-001", "required", "fail", "warning", null, End.AddHours(-3), true, true, true),
            new("tenant", tenant.Key, null, "M365-003", "required", "pass", null, null, End.AddHours(-3), true, true, true),
            new("device", pc.Key, pc.Name, "WIN-002", "required", "pass", null, null, End.AddHours(-20), true, true, true),
            new("device", pc.Key, pc.Name, "WIN-018", "informational", null, null, null, End.AddHours(-20), false, false, true),
        };
        var coverage = new CoverageResult(End, 2, 10, 6, 3, 1, 0, 0, 2, 1, 0, 0.9, 6.0 / 9, 0.1, 10, 9, 0.9, rows, 1, 1);
        return new ReportSnapshot(version, Id(100), Id(200), "Fjord AS", "Europe/Oslo", language, "2026-W41", Start, End,
            End.AddHours(8), [1, 2],
            new ReportConnection("active", Id(300), "Fjord AS", "fjord.example", false, End.AddHours(-3)),
            new ReportLastRun("partial", null, End.AddHours(-3),
                Catalog.GraphModules.Select(m => new ReportModule(m, m == "conditional_access" ? "license_missing" : "available")).ToList()),
            [new ReportRunCount("completed", null, 6), new ReportRunCount("failed", "temporary_error", 1)],
            [
                new ReportEvent(finding, "M365-001", user, "opened", "source_change", "warning", Start.AddDays(1)),
                new ReportEvent(Id(11), "M365-003", tenant, "resolved", "source_change", "critical", Start.AddDays(2)),
                new ReportEvent(Id(12), "M365-005", tenant, "policy_changed", "policy_change", "warning", Start.AddDays(3)),
                new ReportEvent(Id(13), "WIN-002", pc, "subject_retired", "source_change", "critical", Start.AddDays(4)),
            ],
            [
                new ReportOpenFinding(finding, "M365-001", user, "warning", "risk_accepted", Start.AddDays(1), true),
                new ReportOpenFinding(Id(14), "M365-002", user, "critical", "in_progress", Start.AddDays(-20), false),
            ],
            [new ReportDecision(finding, "M365-001", user, "risk_accepted", "Kompenserende tiltak", End.AddDays(60), "Ola Tekniker",
                Start.AddDays(2), true)],
            [new ReportUnavailable("M365-003", "license_missing", 1), new ReportUnavailable("M365-001", null, 2)],
            coverage, DetailsExpired: true,
            InformationalChecks:
            [
                new("M365-004", tenant, End.AddHours(-3), "Saved tenant explanation"),
                new("WIN-018", pc, End.AddHours(-20), "Saved device explanation", [new("Label", "Value")]),
                new("SYS-001", pc, End.AddHours(-2), "Saved freshness explanation"),
            ],
            M365AssessmentDisabled: false,
            SoftwareRisks: [new(Id(15), pc, End.AddHours(-20), "fail", "critical", true, "Saved KEV explanation", "fresh", "2026.10.01",
                new string('a', 64))]);
    }

    /// <summary>A quiet PC-only week: no Microsoft 365, no findings, one Mac and one Windows PC with informational rows.</summary>
    internal static ReportSnapshot QuietPcWeek(string language, int version = 6)
    {
        var win = new ReportSubject("device", Id(21).ToString(), "OFFICE-PC");
        var mac = new ReportSubject("device", Id(22).ToString(), "OFFICE-MAC");
        var rows = new List<CoveragePair>
        {
            new("device", win.Key, win.Name, "WIN-002", "required", "pass", null, null, End.AddHours(-30), true, true, true),
            new("device", mac.Key, mac.Name, "MAC-002", "required", "pass", null, null, End.AddDays(-9), false, false, true),
        };
        var coverage = new CoverageResult(End, 3, 2, 1, 0, 1, 0, 0, 2, 0, 0, 0.5, 1, 0.5, 2, 1, 0.5, rows);
        return new ReportSnapshot(version, Id(101), Id(201), "Kontor AS", "Europe/Oslo", language, "2026-W41", Start, End,
            End.AddHours(7), [3], new ReportConnection("not_connected", null, null, null, null, null), null, [], [], [], [], [],
            coverage, false,
            [
                new("WIN-018", win, End.AddHours(-30), "Saved Windows explanation"),
                new("MAC-006", mac, End.AddDays(-9), "Saved Mac explanation", [new("Label", "Value")]),
            ], null);
    }

    public static TheoryData<string, string, int, string> Digests => new()
    {
        { "connected", "nb", 6, "bbc05a675a9c937392b9edb802927a329106d7427a0897d06e6286ea28cf7dc7" },
        { "connected", "nn", 6, "9138cc4ccbe1efd01edbfe9164c78f1d3965ba34e49e7eeebe14f5d47b6833f1" },
        { "connected", "en", 6, "fabc7c7a564c20f11920e677e02cd913d4d846e4b014301e42f007f972db58cf" },
        { "connected", "nb", 2, "4c84069f20bbe116b6d7f1c76b4885eb69d16a933e84284a974d3af227c77546" },
        { "quiet", "nb", 6, "097cfc0885afa1c0f88fc4263bbffcd0ed7607795b335135ac4b8c887fc1e085" },
        { "quiet", "nn", 6, "8a3c5082e85692424ba36e5b6e2cd169bd19e9974605d6dc346e6fd4e56ee1d6" },
        { "quiet", "en", 6, "d3932b5cfb3d2e9ba04d0086006b2d4a7e24720a538f72ef2f76fa6aa08019ba" },
        { "quiet", "en", 1, "5dd21ab4b98fbe919bb58c4a852f122d0bae3abdefaa28cf47a3fed867d34c71" },
    };

    [Theory]
    [MemberData(nameof(Digests))]
    public void Weekly_snapshots_before_v7_keep_their_original_bytes(string scenario, string language, int version, string digest)
    {
        var snapshot = scenario == "connected" ? ConnectedWeek(language, version) : QuietPcWeek(language, version);
        Assert.Equal(digest, Sha256(ReportHtml.Render(snapshot)));
    }

    public static TheoryData<string, string, int, string> MonthlyAppendixDigests => new()
    {
        { "travel", "nb", 3, "540b2ebbbe21369eacea01b0cd89290e53e673dbf354b484b7dc187f25d47faf" },
        { "travel", "nn", 3, "04559360108b979ffb92b1ae6ac107352cc39eb19bd47b7209513b89920ee2b6" },
        { "travel", "en", 3, "94ec38278ee9f0b80f5ed557bc150ec2d5b62f2d0a2bf50573a27ee1d2a2db88" },
        { "rolig", "nb", 6, "8272a915b9dbee13d43e640eb49825b91ccd189862bbb3a0bf45c6a89ab62e6a" },
        { "rolig", "nn", 6, "8229558d2e6e2efc4c9aa53c5cc80717fbcb3a55c58d834274043d6ef5a87708" },
        { "rolig", "en", 6, "8bf0cdd5a34ca05871bf9506199a09ab1fa9b0236cbaedbe85c032718834dbe0" },
    };

    /// <summary>
    /// The technical appendix uses invariant formats, so its digest is stable across ICU versions; the client sheets use culture
    /// month names and are compared by structure instead.
    /// </summary>
    [Theory]
    [MemberData(nameof(MonthlyAppendixDigests))]
    public void Monthly_snapshots_before_v7_keep_their_original_appendix_bytes(string scenario, string language, int version, string digest)
    {
        var html = ReportHtml.Render(MonthlyReportFixture.Snapshot(scenario, language) with { SnapshotVersion = version });
        var appendix = html[html.IndexOf("<div class=\"technical-appendix\">", StringComparison.Ordinal)..];
        Assert.Equal(digest, Sha256(appendix));
    }

    private static string Sha256(string html) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(html)));
}
