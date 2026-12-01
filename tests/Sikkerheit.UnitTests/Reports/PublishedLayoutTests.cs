using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Reports delivered as v7 and v8 are rendered again from their snapshots and must come out as delivered, also when the snapshot
/// holds exactly what the v9 wording changes (silent PCs, unsupported checks, old SYS-001 answers, other closures, weeks without
/// data). The digests were taken from the committed renderer before v9; the texts below say what those reports keep.
/// </summary>
public sealed class PublishedLayoutTests
{
    private static string Sha256(string html) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(html)));

    private static string Text(string html) => WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " "));

    private static string Appendix(string html) => html[html.IndexOf("<div class=\"technical-appendix\">", StringComparison.Ordinal)..];

    private static string Sheets(string html) => html.Split("<main class=\"report\">")[1].Split("</main>")[0];

    /// <summary>A busy week as v9 saw it: also holds what v10 adds, an issue opened by a change of policy and backup jobs that failed or were not measured.</summary>
    private static ReportSnapshot DeliveredAsV9(string language)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var coverage = new ReportOpenFinding(Guid.Parse("00000000-0000-4000-8000-000000000901"), "SYS-004", new("organization", "org-1", "Fjellstad"), "warning", "new",
            week.PeriodStart.AddDays(3), true);
        var opened = new ReportEvent(coverage.FindingId, "SYS-004", coverage.Subject, "opened", "policy_change", "warning", week.PeriodStart.AddDays(3));
        var jobs = week.Backups!.Jobs.Append(new ReportBackupJob("Veeam B&R", "FJR-HV02", "Uten oppbevaring", "unknown", week.PeriodEnd.AddHours(-20), "success", null, null, null, null, null)).ToList();
        return week with { SnapshotVersion = 9, OpenAtEnd = [.. week.OpenAtEnd, coverage], Events = [.. week.Events, opened], Backups = week.Backups with { Jobs = jobs } };
    }

    public static TheoryData<string, string> V9Digests => new()
    {
        { "nb", "3c07c322fe672768e93ddf9c7b61f4405cb080436a80f440dd9baad080124c99" },
        { "nn", "3d117885310ec6d5234222ed65bfb381675213655dcc3be800e94bbc8ecaf2db" },
        // en as the service renders it (Linux, ICU 74: «Sept»); the digest was first taken on macOS, which writes «Sep». See ReportCulture.
        { "en", "609215c48ca201cb5e94c2e26457825cc7267fc4f0b679384b6eb5ea6249f757" },
    };

    [Theory]
    [MemberData(nameof(V9Digests))]
    public void A_weekly_report_delivered_as_v9_keeps_its_bytes(string language, string digest) =>
        Assert.Equal(digest, Sha256(ReportHtml.Render(DeliveredAsV9(language))));

    public static TheoryData<string, int, string> WeekDigests => new()
    {
        { "nb", 7, "459891e8f5962d8201678e4f070c47a087f0960b95caab09cf38276eeed83576" },
        { "nn", 7, "ee7e799361d490e6ac4f34ddfd9d652c4356959a1c6c48b5723ab99a9d39c3c6" },
        { "en", 7, "d00ab7978dd87b5864197ed82fc423b572be4cf12dd3588bbfb2c369ff3d6ca7" },
        { "nb", 8, "49d6e72aef2609c5205df23585e8ff6dbc22721cc8e286ae9c6dc3390f0ab6c5" },
        { "nn", 8, "f50131e640c0a64fb5d9e9b1af6b8a1a6dda14c0a5548e7c1f818d332bd3c878" },
        { "en", 8, "0dab727c4f157f5e19640d45e681c7187b8dae912a239bff8943739d06d9448f" },
    };

    [Theory]
    [MemberData(nameof(WeekDigests))]
    public void A_weekly_report_delivered_before_v9_keeps_its_bytes(string language, int version, string digest) =>
        Assert.Equal(digest, Sha256(ReportHtml.Render(ReadabilityFixture.Week(language, version))));

    public static TheoryData<string, int, string> MonthAppendixDigests => new()
    {
        { "nb", 7, "7f094920592915451638bad86b51b3bbe7dcbe906d972c3e45c7d02357f6f873" },
        { "nn", 7, "3dd8248f8b7149e331a405b20fe461c8213d28d305e18517db4cfdb1b2b0c5a1" },
        { "en", 7, "b5c092c5f1621ffce3e6759883c5e8f6dd1006c0cd661a1a9c4f38685d5ff795" },
        { "nb", 8, "b7f0e8555a89369d9c10c6e4c3990a043d02edbfbf434f94126172735c2a136e" },
        { "nn", 8, "8182e12ccfa286340d30e38316e32ce53b6919107630c10ed0489a645e568294" },
        { "en", 8, "43a3ee9fba7584c6df226c7edc8d0317f90f63717d71c462c02c21e15f969074" },
    };

    /// <summary>The appendix uses invariant formats; the client sheets use culture month names and are checked by text below.</summary>
    [Theory]
    [MemberData(nameof(MonthAppendixDigests))]
    public void A_monthly_appendix_delivered_before_v9_keeps_its_bytes(string language, int version, string digest) =>
        Assert.Equal(digest, Sha256(Appendix(ReportHtml.Render(ReadabilityFixture.Month(language, version)))));

    [Theory]
    [InlineData(7)] [InlineData(8)]
    public void A_v8_week_keeps_its_percentages_repeated_lines_and_stored_sys_001_answers(int version)
    {
        var html = ReportHtml.Render(ReadabilityFixture.Week("nb", version));
        var text = Text(html);
        foreach (var delivered in new[] { "Dekning ved periodens slutt", "Samsvar", "58,3 %", "Andel utdaterte resultater",
                     "Kontroller uten sikkert resultat", "Ukjent resultat", "Obligatoriske kontrollpunkter med ferskt resultat: 7 / 12",
                     "Oppdaterte agentdata", "Revisjonskategorier", "Utbedret", "Antall: 1", "BitLocker beskytter ikke systemdisken",
                     "PC-er uten kontakt på 14 dager (utenfor dekningen)" })
            Assert.Contains(delivered, text, StringComparison.Ordinal);
        // One line per check and PC, as delivered: 11 unsupported checks on 2 PCs.
        Assert.Equal(22, Regex.Matches(text, "Verdien støttes ikke av agenten på denne maskinen\\.").Count);
        Assert.Equal(22, Regex.Matches(text, "Lagrede fakta er ikke tilgjengelige").Count);
        // The stored SYS-001 answers stay as delivered, also «inside the window» for the PC that went silent.
        var agent = Text(html.Split("<span class=\"id\">SYS-001</span>")[1].Split("</ul>")[0]);
        Assert.Contains("TK-PC04", agent, StringComparison.Ordinal);
        Assert.Contains("Siste fullstendige innsamling er innenfor vinduet.", agent, StringComparison.Ordinal);
        foreach (var v9 in new[] { "Verifisert løst", "Kontrollpunkter med ferskt svar", "Uten svar fra agenten", "Støttes ikke av agenten på",
                     "Følger vi ikke med på" })
            Assert.DoesNotContain(v9, text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(7)] [InlineData(8)]
    public void A_v8_month_keeps_its_fixed_tiles_trend_dashes_and_revisjon(int version)
    {
        var html = ReportHtml.Render(ReadabilityFixture.Month("nb", version));
        var sheets = Text(Sheets(html));
        foreach (var delivered in new[] { "Utbedret av teknikeren", "15 utbedringer er bekreftet av nye kontroller", "Til forsikring og revisjon",
                     "2026-W33", "Endringer som ikke regnes som utbedring: 1", "3 / 6", "Utbedret uten registrert arbeid fra teknikeren (0)" })
            Assert.Contains(delivered, sheets, StringComparison.Ordinal);
        Assert.Contains("<td class=\"r\">—</td>", Sheets(html), StringComparison.Ordinal);
        foreach (var v9 in new[] { "Verifisert løst", "Andre lukkinger", "Ingen data for denne uken", "forsikringsselskap og revisor", "3 av 6" })
            Assert.DoesNotContain(v9, sheets, StringComparison.Ordinal);
    }
}
