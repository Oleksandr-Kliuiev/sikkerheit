using System.Net;
using System.Text.Json;
using Sikkerheit.Host.Platform;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Snapshot v16 (05 «Снимок v16», INV-357): a check has one number and one name in a report, and a check that is answered in part is
/// neither unknown as a whole nor in order. The fixture is a week where the same check used to read 7, 6 and 5 of 7 PCs.
/// </summary>
public sealed class OneNumberReportTests
{
    private const int Current = 21;

    [Fact]
    public void Technical_appendix_freezes_the_reason_and_policy_only_from_v17()
    {
        foreach (var snapshot in new[] { OneNumberReportFixture.Week("en", 17), OneNumberReportFixture.Month("en", 17) })
        {
            var details = new FindingExplanation(12, snapshot.PeriodStart, [new AssessmentReason("admin", "S-1-5-21-9999")]);
            var sample = snapshot with { OpenAtEnd = snapshot.OpenAtEnd.Select(o =>
                o.CheckId == "WIN-008" ? o with { Explanation = details } : o).ToList() };
            var html = ReportHtml.Render(sample);
            Assert.Contains("Policy v12", html, StringComparison.Ordinal);
            Assert.Contains("Unexpected administrator", html, StringComparison.Ordinal);
            Assert.DoesNotContain("S-1-5-21-9999", ReportHtml.Render(sample with { SnapshotVersion = 16 }), StringComparison.Ordinal);
        }
    }

    private static string Text(string html) => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " ")), @"\s+", " ");

    /// <summary>The text of every section of a block; the weekly summary, actions and changes share «wsummary».</summary>
    private static string Block(string html, string id) =>
        Text(string.Join(" ", html.Split($"data-block=\"{id}\"").Skip(1).Select(part => part.Split("data-block=\"")[0])));

    private static int Times(string text, string part) => Regex.Matches(text, Regex.Escape(part)).Count;

    private static string Week(string language = "nb", int version = Current) => ReportHtml.Render(OneNumberReportFixture.Week(language, version));

    private static string Month(string language = "nb", int version = Current) => ReportHtml.Render(OneNumberReportFixture.Month(language, version));

    [Fact]
    public void The_current_snapshot_is_v21() => Assert.Equal(Current, ReportSnapshot.CurrentVersion);

    /// <summary>With SIKKERHEIT_ONE_NUMBER_REPORT_ROOT set, the week and the month of the fixture are written there for a look in a browser.</summary>
    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void The_fixture_renders_as_the_current_snapshot(string language)
    {
        var week = Week(language);
        var month = Month(language);
        Assert.Contains("data-block=\"checks\"", week, StringComparison.Ordinal);
        Assert.Contains("data-block=\"checks\"", month, StringComparison.Ordinal);
        // The appendix gives the name of the issue the widest column; the same report as v15 keeps its five equal columns.
        Assert.Contains("data-block=\"appendix\"", week, StringComparison.Ordinal);
        Assert.Contains("<col style=\"width:27%\">", week[week.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)..], StringComparison.Ordinal);
        Assert.DoesNotContain("<col style=\"width:27%\">", Week(language, 15), StringComparison.Ordinal);
        // What was fixed in the month carries the name of the issue, not the name of the control.
        Assert.DoesNotContain(CheckNames.Name("WIN-016", language), Block(month, "done"), StringComparison.Ordinal);
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_ONE_NUMBER_REPORT_ROOT") is not { Length: > 0 } output) return;
        File.WriteAllText(Path.Combine(output, "week-" + language + ".html"), week);
        File.WriteAllText(Path.Combine(output, "month-" + language + ".html"), month);
        // The browser fixture reads the service's real wire format alongside each matching document.
        foreach (var sample in new[] { OneNumberReportFixture.Week(language, Current), OneNumberReportFixture.Month(language, Current) })
            File.WriteAllText(Path.Combine(output, $"{sample.Kind}-{language}.summary.json"),
                JsonSerializer.Serialize(ReportSummary.From(sample), ApiJson.Options));
    }

    [Fact]
    public void The_week_as_v15_gave_one_check_three_numbers()
    {
        var text = Text(Week(version: 15));
        Assert.Contains("Utdatert programvare (7 av 7 PC-er)", text, StringComparison.Ordinal);
        Assert.Contains("6 av 7 PC-er siden 1. des.", text, StringComparison.Ordinal);
        Assert.Contains("Avvik på 5 av 7 PC-er", text, StringComparison.Ordinal);
        Assert.Contains("30. nov..", text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_check_has_the_same_number_in_the_actions_the_open_issues_and_the_list_of_checks()
    {
        var html = Week();
        // Outdated software: found on seven PCs during the week, closed on one, open on six of the seven the check applies to.
        Assert.Contains("6 av 7 PC-er · åpent siden 1. des.", Block(html, "wsummary"), StringComparison.Ordinal);
        Assert.Contains("Utdatert programvare Advarsel Ny Kjente sårbarheter er rettet i nyere versjon. Anbefalt tiltak Oppdater programmene som har en nyere versjon. Kontroller versjonene på nytt. 6 av 7 PC-er siden 1. des.", Block(html, "wopen"), StringComparison.Ordinal);
        Assert.Contains("Utdatert programvare: 6 av 7 PC-er (KV-PC01, KV-PC02, KV-PC03 og 3 til)", Block(html, "checks"), StringComparison.Ordinal);
        var text = Text(html[..html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)]);
        Assert.DoesNotContain("5 av 7 PC-er", text, StringComparison.Ordinal);
        Assert.DoesNotContain("7 av 7 PC-er)", text, StringComparison.Ordinal);
        // The silent PC has an open issue: it is a deviation, not a PC without an answer.
        var line = ReportChecklist.Build(OneNumberReportFixture.Week("nb", Current)).Single(l => l.CheckId == "WIN-016");
        Assert.Equal(("warning", 7, 6, 0), (line.State, line.Total, line.Fail, line.Unknown));
        var before = ReportChecklist.Build(OneNumberReportFixture.Week("nb", 15)).Single(l => l.CheckId == "WIN-016");
        Assert.Equal((5, 1), (before.Fail, before.Unknown));
    }

    [Fact]
    public void An_open_issue_without_a_coverage_pair_counts_the_same_in_the_open_issues_and_the_list_of_checks()
    {
        // KV-PC08 left the coverage (taken out of use) while its outdated software is still open: it is one more PC in both places.
        var week = OneNumberReportFixture.Week("nb", Current);
        var pc8 = new ReportSubject("device", Guid.Parse("00000000-0000-4000-8000-000000000108").ToString(), "KV-PC08");
        week = week with { OpenAtEnd = [.. week.OpenAtEnd, new(Guid.Parse("00000000-0000-4000-8000-000000000318"), "WIN-016", pc8, "warning", "new",
            OneNumberReportFixture.WeekStart.AddDays(1), true)] };
        var html = ReportHtml.Render(week);
        Assert.Contains("Utdatert programvare Advarsel Ny Kjente sårbarheter er rettet i nyere versjon. Anbefalt tiltak Oppdater programmene som har en nyere versjon. Kontroller versjonene på nytt. 7 av 8 PC-er", Block(html, "wopen"), StringComparison.Ordinal);
        Assert.Contains("Utdatert programvare: 7 av 8 PC-er", Block(html, "checks"), StringComparison.Ordinal);
        var line = ReportChecklist.Build(week).Single(l => l.CheckId == "WIN-016");
        Assert.Equal(("warning", 8, 7), (line.State, line.Total, line.Fail));
        Assert.Contains("KV-PC08", line.Failing);
    }

    [Fact]
    public void What_was_found_and_closed_in_the_period_is_a_count_of_issues_not_a_second_scope()
    {
        var changes = Block(Week(), "wsummary");
        Assert.Contains("7 nye avvik Hovedsakelig: Utdatert programvare (7).", changes, StringComparison.Ordinal);
        Assert.Contains("2 lukket etter ny kontroll Defender-signaturer oppdatert (1) og Utdatert programvare (1). Bekreftet av ny kontroll.", changes, StringComparison.Ordinal);
        Assert.DoesNotContain("(7 av 7 PC-er)", changes, StringComparison.Ordinal);
        Assert.DoesNotContain("(1 PC)", changes, StringComparison.Ordinal);
    }

    [Fact]
    public void Issues_with_a_decision_are_part_of_the_number_and_are_said_beside_it()
    {
        var html = Week();
        // Local administrators on all seven PCs, the risk accepted on two: v15 said 5 of 7 in the table and 6 of 7 in the list.
        Assert.Contains("7 av 7 PC-er · 2 med akseptert risiko siden 30. nov.", Block(html, "wopen"), StringComparison.Ordinal);
        Assert.Contains("Brukere med lokale administratorrettigheter: 7 av 7 PC-er · 2 med akseptert risiko", Block(html, "checks"), StringComparison.Ordinal);
        Assert.Contains("7 avvik fra nye kontroller", Block(html, "wsummary"), StringComparison.Ordinal);
        Assert.Equal(7, new ReportFacts(OneNumberReportFixture.Week("nb", Current)).OpenedByChange.Count);
        Assert.Equal(5, new ReportFacts(OneNumberReportFixture.Week("nb", 15)).OpenedByChange.Count);
        var month = Month();
        Assert.Contains("7 av 7 PC-er · 2 med akseptert risiko", Block(month, "open"), StringComparison.Ordinal);
        Assert.Contains("Brukere med lokale administratorrettigheter: 7 av 7 PC-er · 2 med akseptert risiko", Block(month, "checks"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "Utdatert programvare", "Utdatert eller sårbar programvare", "Programvareoppdateringer og sårbarheter")]
    [InlineData("nn", "Utdatert programvare", "Utdatert eller sårbar programvare", "Programvareoppdateringar og sårbarheiter")]
    [InlineData("en", "Outdated software", "Outdated or vulnerable software", "Software updates and vulnerabilities")]
    public void An_issue_has_one_name_in_the_whole_report(string language, string name, string other, string control)
    {
        var html = Week(language);
        var text = Text(html);
        Assert.DoesNotContain(other, text, StringComparison.Ordinal);
        // The control is named once, in the first column of the list of checks; everywhere else the issue has its one name.
        Assert.Equal(1, Times(text, control));
        Assert.Contains(control, Block(html, "checks"), StringComparison.Ordinal);
        foreach (var block in new[] { "wsummary", "wopen", "wfixed", "checks", "appendix" })
            Assert.Contains(name, Block(html, block), StringComparison.OrdinalIgnoreCase);
        // The same holds for the decisions: the issue under the name of the open table, not the name of the control.
        Assert.Equal(language == "en", Block(html, "wdecisions").Contains("Users with local administrator rights: KV-PC03", StringComparison.Ordinal));
        Assert.Equal(1, Times(text, CheckNames.Name("WIN-008", language)));
    }

    [Theory]
    [InlineData("nb", "Delvis kontrollert", "6 av 7 PC-er i orden · 1 av 7 PC-er uten ferskt svar")]
    [InlineData("nn", "Delvis kontrollert", "6 av 7 PC-ar i orden · 1 av 7 PC-ar utan ferskt svar")]
    [InlineData("en", "Partly checked", "6 of 7 PCs in order · 1 of 7 PCs without a fresh answer")]
    public void A_check_where_six_pcs_are_in_order_and_one_is_silent_is_partly_checked(string language, string state, string found)
    {
        var snapshot = OneNumberReportFixture.Week(language, Current);
        var line = ReportChecklist.Build(snapshot).Single(l => l.CheckId == "WIN-005");
        Assert.Equal(("partial", 7, 0, 1), (line.State, line.Total, line.Fail, line.Unknown));
        var html = ReportHtml.Render(snapshot);
        var checks = Block(html, "checks");
        Assert.Contains($"{CheckNames.Name("WIN-005", language)} {state} {found}", checks, StringComparison.Ordinal);
        // Never in order with a PC that did not answer, and not unknown as a whole either.
        var row = html.Split("data-block=\"checks\"")[1].Split(WebUtility.HtmlEncode(CheckNames.Name("WIN-005", language)))[1].Split("</tr>")[0];
        Assert.DoesNotContain("st-ok", row, StringComparison.Ordinal);
        Assert.Contains("st-unknown", row, StringComparison.Ordinal);
        // The report as v15 called the whole check unknown.
        Assert.Equal("unknown", ReportChecklist.Build(OneNumberReportFixture.Week(language, 15)).Single(l => l.CheckId == "WIN-005").State);
    }

    [Fact]
    public void A_check_without_any_fresh_answer_stays_unknown_and_a_fully_answered_one_is_in_order()
    {
        var week = OneNumberReportFixture.Week("nb", Current);
        var silent = week with
        {
            Coverage = week.Coverage with { Rows = week.Coverage.Rows.Select(r => r.CheckId == "WIN-005" ? r with { Result = null, Fresh = false } : r).ToList() },
        };
        Assert.Equal("unknown", ReportChecklist.Build(silent).Single(l => l.CheckId == "WIN-005").State);
        var answered = week with
        {
            Coverage = week.Coverage with { Rows = week.Coverage.Rows.Select(r => r.CheckId == "WIN-005" ? r with { Result = "pass", Fresh = true } : r).ToList() },
        };
        Assert.Equal("ok", ReportChecklist.Build(answered).Single(l => l.CheckId == "WIN-005").State);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void No_sentence_ends_with_two_full_stops_and_every_label_has_its_language(string language)
    {
        foreach (var snapshot in new[] { OneNumberReportFixture.Week(language, Current), OneNumberReportFixture.Month(language, Current),
                     PaperReportFixture.BusyWeek(language) with { SnapshotVersion = Current, Composition = null },
                     PaperReportFixture.Month(language) with { SnapshotVersion = Current, Composition = null } })
        {
            Assert.Empty(ReportHtml.MissingTranslations(snapshot));
            var html = ReportHtml.Render(snapshot);
            var text = Text(html[html.LastIndexOf("</style>", StringComparison.Ordinal)..]);
            Assert.DoesNotContain("..", text, StringComparison.Ordinal);
            Assert.DoesNotContain("paper.", text, StringComparison.Ordinal);
            Assert.DoesNotContain("@16", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_short_date_that_ends_a_sentence_keeps_one_full_stop()
    {
        Assert.Contains("Kontrollene ble endret 30. nov. Disse avvikene", Block(Week(), "wsummary"), StringComparison.Ordinal);
        Assert.Contains("Kontrollane vart endra 30. nov. Desse avvika", Block(Week("nn"), "wsummary"), StringComparison.Ordinal);
    }

    [Fact]
    public void A_decision_is_told_in_the_words_of_the_portal()
    {
        var appendix = Block(Week(), "appendix");
        Assert.Contains("Brukere med lokale administratorrettigheter risiko akseptert", appendix, StringComparison.Ordinal);
        Assert.DoesNotContain("valgt å leve med", Text(Week()), StringComparison.Ordinal);
        Assert.Contains("valgt å leve med", Text(Week(version: 15)), StringComparison.Ordinal);
    }

    [Fact]
    public void An_account_check_gives_its_accounts_out_of_those_it_applies_to()
    {
        var html = Week();
        Assert.Contains("2 av 13 kontoer · åpent siden 5. nov.", Block(html, "wsummary"), StringComparison.Ordinal);
        Assert.Contains("2 av 13 kontoer siden 5. nov.", Block(html, "wopen"), StringComparison.Ordinal);
        Assert.Contains("Kontoer uten registrert MFA-metode: 2 av 13 kontoer", Block(html, "checks"), StringComparison.Ordinal);
    }
}
