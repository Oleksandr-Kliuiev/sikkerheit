using System.Net;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Snapshot v11 (INV-348): the reports are made without a person. They name no technician and no Atera ticket, a month whose monitoring
/// started in its middle says so instead of «up from 0 at the start», and an agent's reinstall is not new issues.
/// </summary>
public sealed class AutomaticReportTests
{
    private static readonly Regex PersonOrTicket = new("teknik|technician|atera", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static string Visible(string html) => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(Regex.Replace(html, "<style>.*?</style>", "",
        RegexOptions.Singleline), "<[^>]+>", " ")), @"\s+", " ");

    private static ReportSnapshot V11(ReportSnapshot s) => s with { SnapshotVersion = 11 };

    private static ReportSnapshot WithTickets(ReportSnapshot s) => s with { OpenAtEnd = [.. s.OpenAtEnd.Select((o, i) => o with { AteraTicket = i % 2 == 0 ? "4711" : "" })] };

    [Theory]
    [InlineData("nb"), InlineData("nn"), InlineData("en")]
    public void A_v11_report_names_no_technician_and_no_atera_ticket(string language)
    {
        // The same snapshots as v10 do name them: the test would catch a v11 that still prints the old wording.
        var month = WithTickets(PaperReportFixture.Month(language));
        var week = WithTickets(PaperReportFixture.BusyWeek(language));
        Assert.Matches(PersonOrTicket, Visible(ReportHtml.Render(month)));
        Assert.Matches(PersonOrTicket, Visible(ReportHtml.Render(week)));

        var appendix = new ReportComposition([.. ReportBlocks.Default("monthly").Blocks.Where(b => b.Id != "appendix"), new("appendix")]);
        foreach (var html in new[] { ReportHtml.Render(V11(month)), ReportHtml.Render(V11(month) with { Composition = appendix }), ReportHtml.Render(V11(week)) })
            Assert.DoesNotMatch(PersonOrTicket, Visible(html));
    }

    [Theory]
    [InlineData("nb", "Overvåkingen startet 10. okt., så rapporten dekker ikke hele oktober.", "Overvåket fra 10. okt.")]
    [InlineData("en", "Monitoring started on 10 Oct, so the report does not cover all of October.", "Monitored from 10 Oct")]
    public void A_month_watched_from_its_middle_says_so_instead_of_counting_from_its_first_day(string language, string partial, string figure)
    {
        var month = PaperReportFixture.Month(language);
        var m = month.Monthly!;
        // Nothing was watched before 10 October: those days have no pairs.
        var days = m.Days.Select(d => d.Date.Day < 10 ? d with { Coverage = d.Coverage with { Pairs = 0 } } : d).ToList();
        var watched = V11(month) with { Monthly = m with { Days = days, CriticalAtStart = 0 } };

        var text = Visible(ReportHtml.Render(watched));
        Assert.Contains(partial, text, StringComparison.Ordinal);
        Assert.Contains(figure, text, StringComparison.Ordinal);
        Assert.DoesNotContain(language == "en" ? "at the start of the month" : "ved månedsstart", text, StringComparison.Ordinal);

        // A month watched from its first day keeps the start-of-month comparison.
        var whole = Visible(ReportHtml.Render(V11(month)));
        Assert.DoesNotContain(partial, whole, StringComparison.Ordinal);
        Assert.Contains(language == "en" ? "at the start of the month" : "ved månedsstart", whole, StringComparison.Ordinal);
    }

    [Fact]
    public void A_reinstalled_agent_is_not_new_issues_and_its_issues_count_from_when_they_were_first_seen()
    {
        var month = PaperReportFixture.Month("en");
        var pc = new ReportSubject("device", "old-registration", "FJR-PC99");
        var again = pc with { Key = "new-registration" };
        var (oldId, newId) = (Guid.Parse("00000000-0000-4000-8000-000000009901"), Guid.Parse("00000000-0000-4000-8000-000000009902"));
        var first = month.PeriodStart.AddDays(3);
        var reinstall = month.PeriodStart.AddDays(6);
        var events = month.Events.Concat(
        [
            new ReportEvent(oldId, "WIN-009", pc, "opened", "source_change", "critical", first),
            new ReportEvent(newId, "WIN-009", again, "opened", "source_change", "critical", reinstall),
            new ReportEvent(oldId, "WIN-009", pc, "subject_retired", "subject_retired", "critical", reinstall),
        ]).ToList();
        var open = month.OpenAtEnd.Append(new ReportOpenFinding(newId, "WIN-009", again, "critical", "new", reinstall, true)).ToList();
        var snapshot = month with { Events = events, OpenAtEnd = open };

        var before = new ReportFacts(snapshot);
        var after = new ReportFacts(V11(snapshot));
        Assert.Equal(before.New.Count - 1, after.New.Count);
        Assert.Equal(before.Closed.Count - 1, after.Closed.Count);
        Assert.Contains(after.New, e => e.FindingId == oldId);
        Assert.DoesNotContain(after.New, e => e.FindingId == newId);
        Assert.DoesNotContain(after.OpenedByChange, o => o.FindingId == newId);
        Assert.Equal(first, after.FirstSeen(open[^1]));
        Assert.Equal(reinstall, before.FirstSeen(open[^1]));
    }

    [Fact]
    public void The_month_footer_tells_the_state_at_the_month_end_and_when_it_was_made()
    {
        var month = V11(PaperReportFixture.Month("en"));
        var text = Visible(ReportHtml.Render(month));
        Assert.Contains("Status as of 31 October 2026, made", text, StringComparison.Ordinal);
        Assert.Contains("The numbers show the status at the end of October; the report was made", text, StringComparison.Ordinal);
    }
}
