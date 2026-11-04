using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class RevisionReportHtmlTests
{
    internal static RevisionReportModel Sample(string language, bool draft = false)
    {
        var at = new DateTimeOffset(2026, 11, 3, 23, 0, 0, TimeSpan.Zero);
        var revision = new RevisionDto(Guid.NewGuid(), "2-2026", draft ? "draft" : "final", at.AddDays(-202), at,
            [Guid.NewGuid()], ["Oppgradert Aruba 6000 og sjekka tilgjengelege oppdateringar.", "Oppdatert Hyper-V server K3-HV01 med BIOS og iDRAC."],
            [new("network", "attention", "Aruba 2530 kan ikkje oppgraderast pga. feil i firmware."), new("ups", "attention", "Batteri har gått over tid, sjølvtest OK."),
             new("restore_test", "ok", "Testa restore frå Veeam og immutable filtenar."), new("response_plan", "not_checked", null)],
            [new("switch", "HPE Aruba 2530-48G", "J9772A", "YA.16.11.0018", "not_possible", "Venter på ny fiks frå HPE"),
             new("nas", "Synology RS816", null, "7.1.1-42962 Update 9", "checked", null)],
            [new(Guid.NewGuid(), "Anders Nordmann"), new(Guid.NewGuid(), "Kari Nordmann")],
            [new(Guid.NewGuid(), "Lage ein responsplan for korleis ein handterer eit dataangrep.", "open", Guid.NewGuid(), at),
             new(Guid.NewGuid(), "Bør ha backup av M365.", "in_progress", Guid.NewGuid(), at),
             new(Guid.NewGuid(), "Fjerne private program og spel.", "done", Guid.NewGuid(), at)],
            [new("SYS-003", 47, 10, 7), new("SYS-002", 40, 24, 0), new("WIN-002", 58, 2, 4), new("SYS-005", 6, 1, 0)],
            [new("SYS-003", 44, 12, 8, true), new("SYS-002", 30, 34, 0, true)], "1-2026", at, Guid.NewGuid(), draft ? null : at, null, 3,
            new RevisionBackupsDto(7, 6, 1, 0, at.AddDays(-42)), new RevisionDirectoryDto(at.AddHours(-17), true, 90, 46, 3, 58, 9, 2));
        return new RevisionReportModel(revision, "Are Treindustrier Kaupanger", language, "Europe/Oslo", draft);
    }

    [Theory]
    [InlineData("nb"), InlineData("nn"), InlineData("en")]
    public void Report_reads_like_the_revision_report_and_stays_static(string language)
    {
        var html = RevisionReportHtml.Build(Sample(language));
        if (Environment.GetEnvironmentVariable("REVISION_REPORT_OUT") is { Length: > 0 } dir)
        {
            File.WriteAllText(Path.Combine(dir, $"revision-{language}.html"), html);
            File.WriteAllText(Path.Combine(dir, $"revision-{language}-draft.html"), RevisionReportHtml.Build(Sample(language, draft: true)));
        }
        Assert.Contains("2-2026", html);
        Assert.Contains("47 av 64 (73 %)".Replace("av", language == "en" ? "of" : "av"), html);
        Assert.Contains(language == "en" ? "up from 69 %" : language == "nn" ? "opp frå 69 %" : "opp fra 69 %", html);
        Assert.Contains(language == "en" ? "6 of 7 jobs backed up in order" : language == "nn" ? "6 av 7 jobbar tok kopi i orden" : "6 av 7 jobber tok kopi i orden", html);
        Assert.Contains(language == "en" ? "2 domain administrators" : language == "nn" ? "2 domeneadministratorar" : "2 domeneadministratorer", html);
        // The per-job line replaces the organization-level SYS-005 row.
        Assert.DoesNotContain("6 av 7 (86 %)".Replace("av", language == "en" ? "of" : "av"), html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http", html, StringComparison.Ordinal);
    }
}
