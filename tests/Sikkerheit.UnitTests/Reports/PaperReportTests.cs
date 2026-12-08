using System.Net;
using System.Text.RegularExpressions;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// The reports made of blocks (snapshot v9, 05 «Состав отчёта»): the weekly report says only what changed, the monthly report answers
/// first and shows no ids, percentages or account names on the customer's pages, what was left out is named, and the locks hold in the
/// rendering as well as at the door.
/// </summary>
public sealed class PaperReportTests
{
    public static TheoryData<string> Languages => new() { "nb", "nn", "en" };

    private static string L(string key, string language) => ReportTexts.Get(key, language);

    /// <summary>The words a reader sees, styles left out, one space between them.</summary>
    private static string Visible(string html) => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(Regex.Replace(html, "<style>.*?</style>", "", RegexOptions.Singleline),
        "<[^>]+>", " ")), @"\s+", " ");

    private static string ClientPages(string html) => html.Split("<section class=\"block appendix\"")[0];

    private static IReadOnlyList<string> Headings(string html) =>
        [.. Regex.Matches(html, "<h2>(.*?)</h2>", RegexOptions.Singleline).Select(m => WebUtility.HtmlDecode(m.Groups[1].Value))];

    private static string Block(string html, string id) => Regex.Match(html, $"<section class=\"block[^\"]*\" data-block=\"{id}\">.*?</section>", RegexOptions.Singleline).Value;

    private static ReportOpenFinding OpenAt(int n, string check, string severity) =>
        new(Guid.Parse("00000000-0000-4000-8000-" + (900 + n).ToString("000000000000", System.Globalization.CultureInfo.InvariantCulture)), check,
            new("device", "pc-" + n, "PC-" + n), severity, "new", PaperReportFixture.WeekStart, true);

    private static string MonthWith(string language, params ReportOpenFinding[] open) =>
        Visible(ReportHtml.Render(PaperReportFixture.Month(language) with { OpenAtEnd = open }));

    // --- One or several: the sentence a reader sees first follows the number ---

    [Theory]
    [InlineData("en", "1 critical issue is still open and waits for a decision from you.")]
    [InlineData("nb", "1 kritisk problem er fortsatt åpent og venter på en beslutning fra dere.")]
    [InlineData("nn", "1 kritisk problem er framleis ope og ventar på ei avgjerd frå dykk.")]
    public void One_critical_issue_that_waits_is_written_in_the_singular(string language, string sentence) =>
        Assert.Contains(sentence, MonthWith(language, OpenAt(1, "SYS-002", "critical")), StringComparison.Ordinal);

    [Theory]
    [InlineData("en", "2 critical issues are still open, and 1 of them waits for a decision from you.")]
    [InlineData("nb", "2 kritiske problemer er fortsatt åpne, og 1 av dem venter på en beslutning fra dere.")]
    [InlineData("nn", "2 kritiske problem er framleis opne, og 1 av dei ventar på ei avgjerd frå dykk.")]
    public void One_of_several_critical_issues_that_waits_is_written_in_the_singular(string language, string sentence) =>
        Assert.Contains(sentence, MonthWith(language, OpenAt(1, "SYS-002", "critical"), OpenAt(2, "WIN-002", "critical")), StringComparison.Ordinal);

    [Theory]
    [InlineData("en", "2 critical issues are still open, and 2 of them wait for a decision from you.")]
    [InlineData("nb", "2 kritiske problemer er fortsatt åpne, og 2 av dem venter på en beslutning fra dere.")]
    public void Several_critical_issues_that_wait_stay_in_the_plural(string language, string sentence) =>
        Assert.Contains(sentence, MonthWith(language, OpenAt(1, "SYS-002", "critical"), OpenAt(2, "SYS-002", "critical")), StringComparison.Ordinal);

    [Theory]
    [InlineData("en", "1 critical issue is still open.")]
    [InlineData("nb", "1 kritisk problem er fortsatt åpent.")]
    [InlineData("nn", "1 kritisk problem er framleis ope.")]
    public void One_open_critical_issue_is_written_in_the_singular(string language, string sentence) =>
        Assert.Contains(sentence, MonthWith(language, OpenAt(1, "WIN-002", "critical")), StringComparison.Ordinal);

    [Theory]
    [InlineData("en", "No critical issues are open; 1 warning remains open.")]
    [InlineData("nb", "Ingen kritiske problemer er åpne; 1 advarsel står åpen.")]
    [InlineData("nn", "Ingen kritiske problem er opne; 1 åtvaring står open.")]
    public void One_open_warning_is_written_in_the_singular(string language, string sentence) =>
        Assert.Contains(sentence, MonthWith(language, OpenAt(1, "WIN-007", "warning")), StringComparison.Ordinal);

    // --- Weekly report ---

    [Theory]
    [MemberData(nameof(Languages))]
    public void One_issue_left_from_before_is_written_in_the_singular(string language)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var left = week.OpenAtEnd.First(o => !o.NewInPeriod);
        var text = Visible(ReportHtml.Render(week with { OpenAtEnd = [.. week.OpenAtEnd.Where(o => o.NewInPeriod || o.FindingId == left.FindingId)] }));
        var sentence = L("paper.w.sentence.one", language).Replace("{new}", L("paper.w.new.other", language).Replace("{n}", "3")).Replace("{improved}", "3");
        Assert.Contains(sentence, text, StringComparison.Ordinal);
    }

    private static (ReportSnapshot Week, ReportOpenFinding Coverage) WithIssueOpenedByChange(ReportSnapshot week)
    {
        var coverage = OpenAt(70, "SYS-004", "warning") with { Subject = new("organization", "org-1", "Fjellstad"), OpenedAt = week.PeriodStart.AddDays(3) };
        var opened = new ReportEvent(coverage.FindingId, "SYS-004", coverage.Subject, "opened", "policy_change", "warning", coverage.OpenedAt);
        return (week with { OpenAtEnd = [.. week.OpenAtEnd, coverage], Events = [.. week.Events, opened] }, coverage);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void An_issue_opened_by_a_change_of_policy_is_in_the_report_but_is_not_a_new_issue(string language)
    {
        var (week, _) = WithIssueOpenedByChange(PaperReportFixture.BusyWeek(language));
        var html = ReportHtml.Render(week);
        Assert.Contains(L("paper.byChange.title", language), Headings(html));
        var text = Visible(html);
        Assert.Contains(Sikkerheit.Host.Assessment.CheckNames.Name("SYS-004", language) + " (SYS-004)", text, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.byChange.one", language), text, StringComparison.Ordinal);
        Assert.Contains("3 " + L("block.wnew.name", language), text, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_week_with_only_an_issue_opened_by_a_change_is_not_a_week_where_nothing_changed(string language)
    {
        var quiet = PaperReportFixture.QuietWeek(language);
        var (week, _) = WithIssueOpenedByChange(quiet);
        var text = Visible(ReportHtml.Render(week));
        Assert.DoesNotContain(L("paper.w.nothingChanged", language), text, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.w.quiet", language), text, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.byChange.one", language), text, StringComparison.Ordinal);
    }

    [Fact]
    public void An_issue_found_by_a_collection_is_listed_once()
    {
        var week = PaperReportFixture.BusyWeek("en");
        var facts = new ReportFacts(week);
        Assert.Empty(facts.OpenedByChange);
        Assert.Equal(week.OpenAtEnd.Count, facts.New.Count(e => week.OpenAtEnd.Any(o => o.FindingId == e.FindingId)) + facts.StillOpen.Count);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_backup_job_that_is_not_in_order_is_named_with_its_last_good_backup(string language)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var html = ReportHtml.Render(week);
        var block = Visible(Block(html, "wunknown"));
        Assert.Contains("Filserver natt", block, StringComparison.Ordinal);
        Assert.Contains(L("paper.backup.notInOrder", language), block, StringComparison.Ordinal);
        Assert.Contains(L("paper.src.backup.failed", language).Replace("{n}", "1"), block, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.backupNotInOrder.one", language), Visible(html), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_failed_backup_job_is_never_a_quiet_week(string language)
    {
        var quiet = PaperReportFixture.QuietWeek(language);
        var failed = new ReportBackups(quiet.PeriodEnd.AddHours(-2), true, [new("Veeam Agent", "FJR-HV01", "Natt", "fail", null, "failed", null, null, null, null, null)]);
        var text = Visible(ReportHtml.Render(quiet with { Backups = failed }));
        Assert.DoesNotContain(L("paper.w.quiet", language), text, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.backupNotInOrder.one", language), text, StringComparison.Ordinal);
        Assert.Contains(L("paper.backup.noOk", language), text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "1 ikke målt", "Serveren oppgir ikke alt vi trenger")]
    [InlineData("nn", "1 ikkje målt", "Serveren oppgir ikkje alt vi treng")]
    [InlineData("en", "1 not measured", "The server does not report everything we need")]
    public void A_backup_job_that_ran_but_cannot_be_judged_says_so_with_its_last_good_backup(string language, string counted, string reason)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var job = new ReportBackupJob("Veeam B&R", "FJR-HV02", "Uten oppbevaring", "unknown", week.PeriodEnd.AddHours(-20), "success", null, null, null, null, null);
        var block = Visible(Block(ReportHtml.Render(week with { Backups = week.Backups! with { Jobs = [.. week.Backups.Jobs, job] } }), "wunknown"));
        Assert.Contains(counted, block, StringComparison.Ordinal);
        Assert.Contains(reason, block, StringComparison.Ordinal);
        Assert.DoesNotContain(L("backups.stale", language), block, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void Old_backup_facts_still_say_they_are_old(string language)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var job = new ReportBackupJob("Veeam B&R", "FJR-HV02", "Gammel", "unknown", week.PeriodEnd.AddDays(-9), "success", 30, null, null, null, null);
        var block = Visible(Block(ReportHtml.Render(week with { Backups = new(week.PeriodEnd.AddDays(-9), false, [job]) }), "wunknown"));
        Assert.Contains(L("backups.stale", language), block, StringComparison.Ordinal);
    }

    private static ReportSnapshot NewIssueThatEnded(ReportSnapshot week, string eventType, string cause, Func<ReportEvent, ReportEvent, ReportSnapshot, ReportSnapshot>? also = null)
    {
        var first = week.Events[0];
        var ended = first with { EventType = eventType, Cause = cause, OccurredAt = first.OccurredAt.AddDays(1) };
        var snapshot = week with { OpenAtEnd = [.. week.OpenAtEnd.Where(o => o.FindingId != first.FindingId)], Events = [.. week.Events, ended] };
        return also?.Invoke(first, ended, snapshot) ?? snapshot;
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_new_issue_closed_without_a_fix_never_points_at_verified_fixed(string language)
    {
        var html = ReportHtml.Render(NewIssueThatEnded(PaperReportFixture.BusyWeek(language), "subject_retired", "manual_action"));
        var block = Visible(Block(html, "wnew"));
        Assert.Contains(L("paper.w.closedAgainSee", language), block, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.w.goneAgainSee", language), block, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_new_issue_that_was_verified_fixed_points_at_verified_fixed(string language)
    {
        var html = ReportHtml.Render(NewIssueThatEnded(PaperReportFixture.BusyWeek(language), "resolved", "source_change",
            (_, ended, s) => s with { Weekly = s.Weekly! with { Fixes = [.. s.Weekly.Fixes, new(ended, "technician", "Ola B.")] } }));
        var block = Visible(Block(html, "wnew"));
        Assert.Contains(L("paper.w.goneAgainSee", language), block, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.w.closedAgainSee", language), block, StringComparison.Ordinal);
    }

    [Fact]
    public void The_builder_counts_only_verified_fixes_on_the_blocks_about_fixes()
    {
        var week = PaperReportFixture.BusyWeek("en");
        var facts = new ReportFacts(week);
        Assert.NotEmpty(facts.Closed);
        Assert.Equal(facts.Improved.Count, ReportPreviews.Count("wfixed", week, facts));
        var month = PaperReportFixture.Month("en");
        var monthFacts = new ReportFacts(month);
        Assert.Equal(monthFacts.Improved.Count, ReportPreviews.Count("done", month, monthFacts));
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_busy_week_has_only_what_changed_in_the_order_of_the_concept(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.BusyWeek(language));
        Assert.Equal([L("block.guide.name", language), L("block.wsummary.name", language), L("block.wnew.name", language),
            L("block.wfixed.name", language), L("paper.closed.title", language), L("block.wopen.name", language),
            L("block.wunknown.name", language), L("block.wdecisions.name", language), L("block.limits.name", language)], Headings(html));
        Assert.DoesNotContain("informational-checks", html, StringComparison.Ordinal);
        Assert.DoesNotContain("%", Visible(html), StringComparison.Ordinal);
        foreach (var fact in new[] { "informationalChecks", "informationalNote", "coverageNote" })
            Assert.DoesNotContain(L(fact, language), Visible(html), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_week_is_one_sentence_and_four_numbers(string language)
    {
        var text = Visible(ReportHtml.Render(PaperReportFixture.BusyWeek(language)));
        var sentence = L("paper.w.sentence", language).Replace("{new}", L("paper.w.new.other", language).Replace("{n}", "3"))
            .Replace("{improved}", "3").Replace("{open}", "2");
        Assert.Contains(sentence, text, StringComparison.Ordinal);
        Assert.Contains("3 " + L("block.wnew.name", language), text, StringComparison.Ordinal);
        Assert.Contains("2 " + L("block.wopen.name", language) + " " + L("paper.w.fig.before", language), text, StringComparison.Ordinal);
        Assert.Contains("3 " + L("paper.term.unknown", language) + " " + L("paper.w.fig.unknown", language), text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_new_problem_says_what_to_do_and_the_ticket_number_when_it_has_one()
    {
        var html = Block(ReportHtml.Render(PaperReportFixture.BusyWeek("nb")), "wnew");
        var text = Visible(html);
        Assert.Contains("FJR-PC04: BitLocker beskytter ikke systemdisken", text, StringComparison.Ordinal);
        Assert.Contains("Neste steg: " + Texts.Recommendation("WIN-002", "nb"), text, StringComparison.Ordinal);
        Assert.Contains("Atera-sak #48213", text, StringComparison.Ordinal);
        Assert.DoesNotContain("48390", text, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void Only_a_new_check_counts_as_improved_and_other_closings_are_said_apart(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.BusyWeek(language));
        var improved = Visible(Block(html, "wfixed"));
        Assert.Contains(L("paper.w.fixed.tech", language) + " (Ola B.), " + L("paper.w.fixed.confirmed", language), improved, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.fixed.self", language) + ", " + L("paper.w.fixed.confirmed", language), improved, StringComparison.Ordinal);
        Assert.DoesNotContain("FJR-PC02", improved, StringComparison.Ordinal);
        var closings = Regex.Matches(html, "data-block=\"wfixed\"").Count;
        Assert.Equal(2, closings);
        var closed = html[html.LastIndexOf("data-block=\"wfixed\"", StringComparison.Ordinal)..];
        Assert.Contains("FJR-PC02", Visible(closed.Split("</section>")[0]), StringComparison.Ordinal);
        Assert.Contains(L("paper.closed.sub", language), Visible(closed.Split("</section>")[0]), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void An_unknown_is_named_with_why_and_the_numbers_say_what_they_rest_on(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.BusyWeek(language));
        var text = Visible(Block(html, "wunknown"));
        Assert.Contains(L("paper.unknown.pc", language).Replace("{name}", "FJR-PC09"), text, StringComparison.Ordinal);
        Assert.Contains(CheckNames.Name("SYS-003", language) + " (SYS-003): FJR-PC10", text, StringComparison.Ordinal);
        Assert.Contains(L("reason.build_not_in_catalog", language), text, StringComparison.Ordinal);
        Assert.Contains(L("sources.m365", language), text, StringComparison.Ordinal);
        Assert.Contains(L("paper.src.pcs", language).Replace("{fresh}", "9").Replace("{total}", L("paper.n.pc.other", language).Replace("{n}", "10")).Replace("{window}", L("paper.window.days", language).Replace("{n}", "3")), text, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_week_where_nothing_changed_is_one_page_that_says_so(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.QuietWeek(language));
        var text = Visible(html);
        Assert.Contains(L("paper.w.quiet", language), text, StringComparison.Ordinal);
        Assert.Equal([L("block.wsummary.name", language), L("block.wunknown.name", language), L("block.limits.name", language)], Headings(html));
        foreach (var empty in new[] { "block.wnew.name", "block.wfixed.name", "block.wopen.name", "block.wdecisions.name", "paper.closed.title" })
            Assert.DoesNotContain("<h2>" + L(empty, language) + "</h2>", html, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.unknown.none", language), text, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"guide\"", html, StringComparison.Ordinal);
        Assert.Equal("0", Regex.Match(text, $"(\\d+) {L("block.wnew.name", language)}").Groups[1].Value);
    }

    [Fact]
    public void A_block_that_is_on_but_has_nothing_is_not_printed_empty()
    {
        var week = PaperReportFixture.BusyWeek("nb") with { Decisions = [] };
        var html = ReportHtml.Render(week);
        Assert.DoesNotContain("data-block=\"wdecisions\"", html, StringComparison.Ordinal);
        // Left out because it is empty, not chosen away: «Hva rapporten ikke sier» does not name it.
        Assert.DoesNotContain("Akseptert risiko", Visible(Block(html, "limits")), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_problem_of_the_whole_tenant_is_said_to_be_in_microsoft_365(string language)
    {
        var text = Visible(ReportHtml.Render(PaperReportFixture.BusyWeek(language)));
        Assert.DoesNotContain(L("wholeTenant", language), text, StringComparison.Ordinal);
        Assert.Contains("Microsoft 365: ", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "denne uken")]
    [InlineData("nn", "denne veka")]
    [InlineData("en", "this week")]
    public void A_month_counts_the_days_it_was_read_and_never_says_this_week(string language, string words) =>
        Assert.DoesNotContain(words, Visible(ReportHtml.Render(PaperReportFixture.Month(language))), StringComparison.Ordinal);

    [Fact]
    public void The_csv_of_open_problems_stays()
    {
        var text = System.Text.Encoding.UTF8.GetString(ReportCsv.Render(PaperReportFixture.BusyWeek("nb")));
        Assert.Contains("FJR-PC06", text, StringComparison.Ordinal);
        Assert.Contains("ny.ansatt@fjellstad.example", text, StringComparison.Ordinal);
    }

    // --- Monthly report ---

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_first_page_is_the_answer_without_ids_percentages_or_account_names(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.Month(language));
        var client = ClientPages(html);
        var text = Visible(client);
        Assert.DoesNotMatch(@"(?:M365|WIN|MAC|SYS|LIN|DNS)-\d{3}", text);
        Assert.DoesNotContain("%", text, StringComparison.Ordinal);
        Assert.DoesNotContain("@example.test", text, StringComparison.Ordinal);
        Assert.DoesNotContain(L("informationalChecks", language), text, StringComparison.Ordinal);
        // The answer comes first: the summary, what we need from the customer and what was found after the month.
        Assert.StartsWith(L("block.guide.name", language), string.Concat(Headings(html).Take(1)), StringComparison.Ordinal);
        Assert.Equal(L("block.glance.name", language), Headings(html)[1]);
        Assert.Equal(L("block.asks.name", language), Headings(html)[2]);
        Assert.Contains(L("paper.after.title", language), Visible(Block(html, "glance")), StringComparison.Ordinal);
        Assert.Contains(Visible(L("paper.ask.mini.more", language)), Visible(Block(html, "glance")), StringComparison.Ordinal);
        Assert.Contains("TK-MAC01", Visible(Block(html, "asks")), StringComparison.Ordinal);
    }

    [Fact]
    public void Facts_for_the_insurer_tick_only_what_was_in_order_and_name_the_unknown()
    {
        var html = ReportHtml.Render(PaperReportFixture.Month("nb") with { });
        var evidence = Block(html, "evidence");
        var text = Visible(evidence);
        Assert.Contains("Etter 31. oktober 2026: BitLocker beskytter ikke systemdisken", text, StringComparison.Ordinal);
        // Nothing in this month was entirely in order: no tick anywhere, the numbers stand as they are.
        Assert.DoesNotContain("t-done", evidence, StringComparison.Ordinal);
        Assert.Contains("ukjent", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_technical_appendix_is_optional_short_and_keeps_ids_for_the_it_contact()
    {
        var month = PaperReportFixture.Month("nb");
        var full = ReportHtml.Render(month);
        Assert.Contains("data-block=\"appendix\"", full, StringComparison.Ordinal);
        Assert.Matches(@"(?:WIN|SYS|M365)-\d{3}", full[full.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)..]);
        var shortAppendix = new ReportComposition([new("glance"), new("limits"), new("appendix", new Dictionary<string, string> { ["size"] = "short" })]);
        var text = Visible(ReportHtml.Render(month with { Composition = shortAppendix }));
        Assert.Contains(L("paper.ap.findings", "nb"), text, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.ap.changes", "nb"), text, StringComparison.Ordinal);
        var without = ReportHtml.Render(month with { Composition = new([new("glance"), new("limits")]) });
        Assert.DoesNotContain("data-block=\"appendix\"", without, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_removed_block_is_named_and_sentences_that_refer_to_it_change(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.Month(language, PaperReportFixture.Trimmed()));
        var limits = Visible(Block(html, "limits"));
        foreach (var removed in new[] { "block.guide.name", "block.held.name", "block.evidence.name", "block.appendix.name", "block.trend.name", "block.coverage.name", "block.daily.name" })
            Assert.Contains(L(removed, language), limits, StringComparison.Ordinal);
        // The appendix is gone: the hidden groups point at the technician, not at the appendix.
        var done = Visible(Block(html, "done"));
        Assert.Contains(L("paper.m.onRequest.other", language), done, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.m.inAppendix.other", language), done, StringComparison.Ordinal);
        // With the appendix in place the same sentence points at it.
        var kept = ReportHtml.Render(PaperReportFixture.Month(language, new ReportComposition([new("glance"), new("asks"), new("done", new Dictionary<string, string> { ["groups"] = "tech" }), new("limits"), new("appendix")])));
        Assert.Contains(L("paper.m.inAppendix.other", language), Visible(Block(kept, "done")), StringComparison.Ordinal);
    }

    [Fact]
    public void Options_of_a_block_are_applied_and_what_they_hide_is_named()
    {
        var composition = new ReportComposition([new("glance"), new("asks"), new("open", new Dictionary<string, string> { ["which"] = "critical" }), new("limits")]);
        var open = Visible(Block(ReportHtml.Render(PaperReportFixture.Month("nb", composition)), "open"));
        Assert.Contains("Windows-versjonen får ikke lenger oppdateringer", open, StringComparison.Ordinal);
        Assert.DoesNotContain("Lite ledig plass på systemdisken", open, StringComparison.Ordinal);
        Assert.Contains("3 advarsler er åpne", open, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_answers_block_returns_while_it_has_items(string language)
    {
        var withoutAsks = new ReportComposition([new("glance"), new("done"), new("limits")]);
        var html = ReportHtml.Render(PaperReportFixture.Month(language, withoutAsks));
        Assert.Contains("data-block=\"asks\"", html, StringComparison.Ordinal);
        // Right after the summary, and not named as left out.
        Assert.Equal(L("block.glance.name", language), Headings(html)[0]);
        Assert.Equal(L("block.asks.name", language), Headings(html)[1]);
        Assert.DoesNotContain(L("block.asks.name", language), Visible(Block(html, "limits")), StringComparison.Ordinal);
        // No items left: the block may be removed, and it is said so when it is.
        var quiet = PaperReportFixture.Month(language, withoutAsks) with { OpenAtEnd = [], Monitoring = new(72, 48, []) };
        var empty = ReportHtml.Render(quiet);
        Assert.DoesNotContain("data-block=\"asks\"", empty, StringComparison.Ordinal);
        Assert.Contains(L("block.asks.name", language), Visible(Block(empty, "limits")), StringComparison.Ordinal);
    }

    [Fact]
    public void Blocks_the_catalog_does_not_print_empty_stay_out_when_nothing_is_there()
    {
        var month = PaperReportFixture.Month("nb");
        var quiet = month with { Monthly = month.Monthly! with { Grid = [], After = [] } };
        var html = ReportHtml.Render(quiet with { Composition = new([new("glance"), new("held"), new("daily"), new("limits")]) });
        Assert.DoesNotContain("data-block=\"held\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("data-block=\"daily\"", html, StringComparison.Ordinal);
    }

    [Fact]
    public void A_comment_is_escaped_keeps_its_lines_and_shows_who_wrote_it()
    {
        var composition = new ReportComposition([new("glance"), new("comment"), new("limits")], "Første linje <b>\nAndre linje");
        var html = ReportHtml.Render(PaperReportFixture.Month("nb", composition));
        Assert.Contains("Første linje &lt;b&gt;<br>Andre linje", html, StringComparison.Ordinal);
        Assert.Contains("Ingrid Solheim", Visible(Block(html, "comment")), StringComparison.Ordinal);
        // An empty comment is simply not there.
        var none = ReportHtml.Render(PaperReportFixture.Month("nb", new ReportComposition([new("glance"), new("comment"), new("limits")], "   ")));
        Assert.DoesNotContain("data-block=\"comment\"", none, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 1)]
    public void A_draft_is_marked_and_otherwise_the_same_document(bool draft, int marks)
    {
        var html = ReportHtml.Render(PaperReportFixture.BusyWeek("nb"), draft);
        Assert.Equal(marks, Regex.Matches(html, ">Utkast<").Count);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Untrusted_text_is_escaped_everywhere()
    {
        var snapshot = PaperReportFixture.BusyWeek("nb") with
        {
            OrganizationName = "<img src=x onerror=alert(1)>",
            Decisions = [new(Guid.NewGuid(), "WIN-008", new("device", "x", "\"><svg onload=alert(1)>"), "risk_accepted", "</td><script>alert(1)</script>\u202E", null, "<b>tech</b>", PaperReportFixture.WeekStart, false)],
        };
        var html = ReportHtml.Render(snapshot);
        Assert.DoesNotContain("<img src=x", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<svg onload", html, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", html, StringComparison.Ordinal);
        // The running footer of the printed pages takes the customer's name as CSS text.
        Assert.Matches("@bottom-left \\{ content: \"[^\"<>]*\"", html);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void Every_report_renders_in_every_language(string language)
    {
        foreach (var snapshot in new[] { PaperReportFixture.BusyWeek(language), PaperReportFixture.QuietWeek(language), PaperReportFixture.Month(language),
                     PaperReportFixture.Month(language, PaperReportFixture.Trimmed()),
                     PaperReportFixture.Month(language, new ReportComposition([new("guide"), new("glance"), new("asks"), new("comment"), new("trend"), new("done"), new("open"), new("held"), new("coverage"), new("daily"), new("evidence"), new("limits"), new("appendix")], "Kommentar")) })
        {
            Assert.Empty(ReportHtml.MissingTranslations(snapshot));
            var html = ReportHtml.Render(snapshot);
            Assert.StartsWith($"<!doctype html>\n<html lang=\"{language}\">", html, StringComparison.Ordinal);
            Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
            if (language == "nn") Assert.Matches("ikkje|frå", Visible(html));
            if (language == "en") Assert.DoesNotContain("Forbedret", Visible(html), StringComparison.Ordinal);
        }
    }

    // --- What a report may claim ---

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_fix_with_no_recorded_work_is_not_said_to_have_fixed_itself(string language)
    {
        var busy = PaperReportFixture.BusyWeek(language);
        var week = busy with { Weekly = busy.Weekly! with { Fixes = [.. busy.Weekly.Fixes.Select(f => f.Attribution == "technician" ? f with { Attribution = "unattributed", By = null } : f)] } };
        var improved = Visible(Block(ReportHtml.Render(week), "wfixed"));
        Assert.Contains(L("paper.w.fixed.unattributed", language) + ", " + L("paper.w.fixed.confirmed", language), improved, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.fixed.self", language) + ", " + L("paper.w.fixed.confirmed", language), improved, StringComparison.Ordinal);

        var source = PaperReportFixture.Month(language);
        var month = source with { Monthly = source.Monthly! with { Fixes = [.. source.Monthly.Fixes.Select(f => f.Attribution == "technician" ? f with { Attribution = "unattributed" } : f)] } };
        var html = ReportHtml.Render(month);
        var done = Visible(Block(html, "done"));
        Assert.Contains(L("paper.m.done.unattributed", language), done, StringComparison.Ordinal);
        Assert.Contains(L("paper.m.done.unattributed.sub", language), done, StringComparison.Ordinal);
        Assert.DoesNotContain(L("paper.m.done.tech", language), done, StringComparison.Ordinal);
        // Only what fixes itself is called that, and without the claim that nobody worked on the rest.
        Assert.Contains(L("paper.m.done.self", language), done, StringComparison.Ordinal);
        Assert.Contains(L("paper.ap.note.unattributed", language), Visible(html[html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)..]), StringComparison.Ordinal);
    }

    [Fact]
    public void Work_that_is_not_shown_is_counted_as_unrecorded()
    {
        var source = PaperReportFixture.Month("nb", PaperReportFixture.Trimmed());
        var text = Visible(Block(ReportHtml.Render(source with { Monthly = source.Monthly! with { Fixes = [.. source.Monthly.Fixes.Select(f => f with { Attribution = "unattributed" })] } }), "done"));
        Assert.Contains("15 problemer ble borte uten registrert arbeid", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "2. november 2026")]
    [InlineData("nn", "2. november 2026")]
    [InlineData("en", "2 November 2026")]
    public void A_corrected_report_says_on_the_cover_which_version_it_replaces(string language, string date)
    {
        var week = PaperReportFixture.BusyWeek(language);
        var label = $"<dt>{L("paper.meta.version", language)}</dt>";
        Assert.DoesNotContain(label, ReportHtml.Render(week), StringComparison.Ordinal);
        var html = ReportHtml.Render(week with { Replaces = new(2, 1, PaperReportFixture.WeekEnd.AddHours(7)) });
        Assert.Contains(label + "<dd>" + L("paper.meta.versionValue", language).Replace("{version}", "2", StringComparison.Ordinal).Replace("{old}", "1", StringComparison.Ordinal).Replace("{date}", date, StringComparison.Ordinal) + "</dd>", html, StringComparison.Ordinal);
        // The browser proposes the title as the name of the PDF.
        Assert.Contains($" — {L("paper.meta.version", language)} 2</title>", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("monthly", "Treverk AS", 2, "html", "monthly-treverk-as-2026-10-v2.html")]
    [InlineData("monthly", "Blåbær & Sønner AS", 1, "csv", "monthly-blabaer-sonner-as-2026-10-v1.csv")]
    [InlineData("weekly", "«  »", 1, "html", "weekly-2026-W44-v1.html")]
    public void A_downloaded_file_is_named_by_kind_customer_period_and_version_in_ascii(string kind, string customer, int version, string extension, string expected)
    {
        var report = new Sikkerheit.Host.Data.Report
        {
            Kind = kind, Timezone = "Europe/Oslo", Version = version,
            PeriodStart = kind == "monthly" ? DateTimeOffset.Parse("2026-09-30T22:00:00Z") : PaperReportFixture.WeekStart,
        };
        Assert.Equal(expected, ReportService.DownloadName(report, customer, extension));
    }

    [Fact]
    public void A_long_customer_name_is_cut_without_a_loose_hyphen()
    {
        var slug = ReportService.Slug(new string('a', 39) + " bbb");
        Assert.Equal(new string('a', 39), slug);
        Assert.Matches("^[a-z0-9-]{1,40}$", ReportService.Slug("Ærlig Østfold Å-senteret " + new string('x', 60)));
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void A_row_status_holds_for_the_whole_row_and_a_suppressed_problem_is_not_the_customers_choice(string language)
    {
        var month = PaperReportFixture.Month(language);
        ReportOpenFinding Open(string pc, string state, string? ticket = null) =>
            new(Guid.NewGuid(), "WIN-005", new("device", pc, pc), "warning", state, month.PeriodStart, false, ticket);
        string Row(params ReportOpenFinding[] open) => Visible(Block(ReportHtml.Render(month with { OpenAtEnd = open }), "open"));
        var (accepted, suppressed, ticket) = (L("paper.m.open.accepted", language), L("paper.m.open.suppressed", language), L("paper.m.open.working", language));

        Assert.Contains(accepted, Row(Open("PC-A", "risk_accepted"), Open("PC-B", "risk_accepted")), StringComparison.Ordinal);
        var onlySuppressed = Row(Open("PC-A", "suppressed"));
        Assert.Contains(suppressed, onlySuppressed, StringComparison.Ordinal);
        Assert.DoesNotContain(accepted, onlySuppressed, StringComparison.Ordinal);
        Assert.DoesNotContain(accepted, Row(Open("PC-A", "risk_accepted"), Open("PC-B", "new")), StringComparison.Ordinal);
        Assert.Contains(ticket, Row(Open("PC-A", "new", "48213"), Open("PC-B", "new", "48214")), StringComparison.Ordinal);
        Assert.DoesNotContain(ticket, Row(Open("PC-A", "new", "48213"), Open("PC-B", "new")), StringComparison.Ordinal);
        Assert.DoesNotContain(ticket, Row(Open("PC-A", "in_progress")), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_insurer_lines_claim_only_what_was_confirmed_and_say_in_words_which_were_in_order(string language)
    {
        var source = PaperReportFixture.Month(language);
        var evidence = Block(ReportHtml.Render(source), "evidence");
        Assert.Contains("<span class=\"sr-only\">" + L("paper.ev.mark.partial", language) + " </span>", evidence, StringComparison.Ordinal);
        Assert.Contains(L("paper.ev.sub", language).Replace("{month}", MonthlyName(language), StringComparison.Ordinal), Visible(evidence), StringComparison.Ordinal);
        // «3 av 6 var kryptert. 3 ukjent» read as three unencrypted PCs: what is not confirmed says why.
        Assert.Contains(L("paper.ev.unknown.other", language).Replace("{n}", "3", StringComparison.Ordinal), Visible(evidence), StringComparison.Ordinal);

        var allGood = source with { Monthly = source.Monthly! with { Grid = [.. source.Monthly.Grid.Select(g => g.Family == "mfa_required" ? g with { States = [.. g.States.Select(_ => "ok")] } : g)] } };
        var good = Block(ReportHtml.Render(allGood), "evidence");
        Assert.Contains("<span class=\"sr-only\">" + L("paper.ev.mark.ok", language) + " </span>", good, StringComparison.Ordinal);
        Assert.Contains(L("paper.ev.mfa.all", language).Replace("{month}", MonthlyName(language), StringComparison.Ordinal), Visible(good), StringComparison.Ordinal);
        Assert.DoesNotContain("alle brukere", Visible(good), StringComparison.Ordinal);
    }

    private static string MonthlyName(string language) => language == "en" ? "October" : "oktober";

    [Theory]
    [MemberData(nameof(Languages))]
    public void Unknown_is_counted_in_check_points_like_the_coverage_in_the_portal(string language)
    {
        var week = PaperReportFixture.BusyWeek(language);
        Assert.Equal(week.Coverage.Pairs - week.Coverage.FreshPass - week.Coverage.FreshFail, new ReportFacts(week).UnknownPoints);
        var text = Visible(ReportHtml.Render(week));
        Assert.Contains(L("paper.w.unknownSentence", language).Replace("{what}", L("paper.w.things.other", language).Replace("{n}", "3", StringComparison.Ordinal), StringComparison.Ordinal), text, StringComparison.Ordinal);
        Assert.DoesNotContain(" ting.", text, StringComparison.Ordinal);
        var single = week with
        {
            Monitoring = new(72, 48, []), Backups = null,
            Coverage = week.Coverage with { Pairs = 1, FreshPass = 0, FreshFail = 0, Rows = [new("device", "pc", "FJR-PC10", "SYS-003", "required", "unknown", null, "build_not_in_catalog", null, false, false, true)] },
        };
        Assert.Contains("1 " + L("paper.term.unknown", language) + " " + L("paper.w.fig.unknown.one", language), Visible(ReportHtml.Render(single)), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_monthly_grid_names_a_control_as_on_the_controls_page_and_never_as_a_sentence(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.Month(language, PaperReportFixture.AllBlocks()));
        var daily = Visible(Block(html, "daily"));
        Assert.Contains(L("paper.family.os_updates", language), daily, StringComparison.Ordinal);
        Assert.Contains(L("paper.family.os_supported", language), daily, StringComparison.Ordinal);
        Assert.DoesNotContain(MonthlyReportHtml.Text(language, "family.os_updates"), daily, StringComparison.Ordinal);
        Assert.DoesNotContain(MonthlyReportHtml.Text(language, "family.disk_encryption"), daily, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Languages))]
    public void The_words_of_the_portal_are_the_words_of_the_report(string language)
    {
        var week = Visible(ReportHtml.Render(PaperReportFixture.BusyWeek(language)));
        Assert.Contains(L("paper.closed.title", language), week, StringComparison.Ordinal);
        Assert.Contains(L("paper.w.ticket", language).Replace("{n}", "48213", StringComparison.Ordinal), week, StringComparison.Ordinal);
        foreach (var old in new[] { "Lukket uten bekreftelse", "Lukka utan stadfesting", "servicedesken ·", "ved sjekk" })
            Assert.DoesNotContain(old, week + Visible(ReportHtml.Render(PaperReportFixture.Month(language))), StringComparison.Ordinal);
        Assert.Contains(L("paper.kind.monthly", language), Visible(ReportHtml.Render(PaperReportFixture.Month(language))), StringComparison.Ordinal);
    }

    [Fact]
    public void Accepted_and_suppressed_are_both_explained_above_the_weekly_list()
    {
        Assert.Contains("undertrykt", L("paper.w.decisions.sub", "nb"), StringComparison.Ordinal);
        Assert.Contains("suppressed", L("paper.w.decisions.sub", "en"), StringComparison.Ordinal);
    }

    // --- Composition rules ---

    [Fact]
    public void The_defaults_and_built_in_templates_are_valid_compositions()
    {
        foreach (var kind in Catalog.ReportKinds) ReportBlocks.Validate(kind, ReportBlocks.Default(kind));
        foreach (var template in Catalog.ReportBuiltInTemplates)
        {
            var blocks = template.Blocks.Select(id => new ReportBlockChoice(id, template.Options.Any(o => o.Block == id)
                ? template.Options.Where(o => o.Block == id).ToDictionary(o => o.Option, o => o.Value) : null)).ToList();
            ReportBlocks.ValidateBlocks(template.Kind, blocks);
            Assert.False(string.IsNullOrEmpty(ReportTexts.Get($"template.{template.Slug}.name", "nb")));
        }
        Assert.Equal(["guide", "wsummary", "wnew", "wfixed", "wopen", "wunknown", "wdecisions", "checks", "limits", "appendix"], ReportBlocks.Default("weekly").Blocks.Select(b => b.Id));
        Assert.Equal(["guide", "glance", "asks", "comment", "done", "open", "held", "evidence", "checks", "limits", "appendix"], ReportBlocks.Default("monthly").Blocks.Select(b => b.Id));
    }

    [Theory]
    [InlineData("weekly", "wsummary")]
    [InlineData("weekly", "wunknown")]
    [InlineData("weekly", "limits")]
    [InlineData("monthly", "glance")]
    [InlineData("monthly", "limits")]
    public void A_locked_block_cannot_be_left_out(string kind, string block)
    {
        var without = new ReportComposition(ReportBlocks.Default(kind).Blocks.Where(b => b.Id != block).ToList());
        var error = Assert.Throws<ApiProblemException>(() => ReportBlocks.Validate(kind, without));
        Assert.Equal(ProblemCodes.ValidationFailed, error.Code);
    }

    [Theory]
    [InlineData("monthly", new[] { "done", "glance", "limits" }, "before the summary")]
    [InlineData("monthly", new[] { "glance", "limits", "done" }, "before the appendix")]
    [InlineData("monthly", new[] { "glance", "appendix", "limits" }, "appendix must be last")]
    [InlineData("weekly", new[] { "wsummary", "wunknown", "wnew", "limits", "guide" }, "before the appendix")]
    [InlineData("weekly", new[] { "wsummary", "wsummary", "wunknown", "limits" }, "twice")]
    [InlineData("weekly", new[] { "wsummary", "wunknown", "glance", "limits" }, "does not belong")]
    public void The_order_keeps_the_answer_first_and_the_limits_last(string kind, string[] blocks, string expected)
    {
        var composition = new ReportComposition(blocks.Select(id => new ReportBlockChoice(id)).ToList());
        var error = Assert.Throws<ApiProblemException>(() => ReportBlocks.Validate(kind, composition));
        Assert.Equal(ProblemCodes.ValidationFailed, error.Code);
        Assert.Contains(expected, error.Detail!, StringComparison.Ordinal);
    }

    [Fact]
    public void Options_belong_to_their_block_and_a_weekly_report_has_no_comment()
    {
        var wrongOption = new ReportComposition([new("wsummary", new Dictionary<string, string> { ["groups"] = "tech" }), new("wunknown"), new("limits")]);
        Assert.Throws<ApiProblemException>(() => ReportBlocks.Validate("weekly", wrongOption));
        var wrongValue = new ReportComposition([new("glance"), new("open", new Dictionary<string, string> { ["which"] = "some" }), new("limits")]);
        Assert.Throws<ApiProblemException>(() => ReportBlocks.Validate("monthly", wrongValue));
        Assert.Throws<ApiProblemException>(() => ReportBlocks.Validate("weekly", new ReportComposition(ReportBlocks.Default("weekly").Blocks, "Hei")));
    }

    [Fact]
    public void The_applied_composition_returns_the_answers_block_right_after_the_summary_and_drops_an_empty_comment()
    {
        var requested = new ReportComposition([new("glance"), new("done"), new("asks"), new("limits")], "  ");
        var applied = ReportBlocks.Effective("monthly", requested, askItems: 2);
        Assert.Equal(["glance", "asks", "done", "limits"], applied.Blocks.Select(b => b.Id));
        Assert.Null(applied.Comment);
        Assert.Equal(["glance", "done", "limits"], ReportBlocks.Effective("monthly", new([new("glance"), new("done"), new("limits")]), 0).Blocks.Select(b => b.Id));
    }
}
