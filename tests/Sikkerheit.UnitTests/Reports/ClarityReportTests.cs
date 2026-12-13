using System.Net;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Reports;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ClarityReportTests
{
    private const int Version = 18;
    private static string Body(string html) => Regex.Replace(
        WebUtility.HtmlDecode(Regex.Replace(html.Split("<body>")[1], "<[^>]+>", " ")), @"\s+", " ");

    [Theory]
    [InlineData("nb", "Vi fikk bare noen av kontrollene fra KV-PC07", "full skanning", "KV-PC07: alle PC-kontroller")]
    [InlineData("nn", "Vi fekk berre nokre av kontrollane frå KV-PC07", "full skanning", "KV-PC07: alle PC-kontrollar")]
    [InlineData("en", "We received only some check results from KV-PC07", "full scan", "KV-PC07: all PC checks")]
    public void A_partial_response_keeps_the_missing_checks_visible_without_calling_the_whole_pc_silent(
        string language, string partial, string full, string silent)
    {
        foreach (var saved in new[] { OneNumberReportFixture.Week(language, 19), OneNumberReportFixture.Month(language, 19) })
        {
            var old = Body(ReportHtml.Render(saved));
            Assert.Contains(silent, old, StringComparison.Ordinal);
            Assert.DoesNotContain(partial, old, StringComparison.Ordinal);
            var devices = saved.Monitoring!.Devices.Select(d => d.Name != "KV-PC07" ? d : d with
            {
                LastDataAt = saved.PeriodEnd.AddDays(-12), LastPartialScanAt = saved.PeriodEnd.AddHours(-1),
            }).ToList();
            var sample = saved with { SnapshotVersion = 20, Monitoring = saved.Monitoring with { Devices = devices } };
            var facts = new ReportFacts(sample);
            Assert.Empty(facts.AskSilent);
            Assert.Contains(facts.Unknown, u => u.Kind == "check" && u.Subjects!.Contains("KV-PC07"));
            Assert.DoesNotContain(facts.Unknown, u => u.Kind == "pc" && u.Name == "KV-PC07");
            var text = Body(ReportHtml.Render(sample));
            Assert.Contains(full, text, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(partial, text, StringComparison.Ordinal);
            Assert.DoesNotContain(silent, text, StringComparison.Ordinal);
            Assert.DoesNotContain("read.", text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("nb", "Anbefalt tiltak", "bekreftet", "uten nytt svar fra", "Mangler svar fra")]
    [InlineData("nn", "Tilrådd tiltak", "stadfesta", "utan nytt svar frå", "Manglar svar frå")]
    [InlineData("en", "Recommended action", "confirmed", "no recent confirmation from", "No recent result from")]
    public void Actions_and_unconfirmed_results_are_specific_to_the_right_pc_in_both_periods(
        string language, string action, string confirmed, string pending, string missing)
    {
        foreach (var sample in new[] { OneNumberReportFixture.Week(language, Version), OneNumberReportFixture.Month(language, Version) })
        {
            var html = ReportHtml.Render(sample);
            var main = Body(html.Split("data-block=\"appendix\"")[0]);
            var checks = html.Split("data-block=\"checks\"")[1].Split("</section>")[0];
            Assert.Contains(action, main, StringComparison.Ordinal);
            Assert.Contains(confirmed, main, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(pending + " KV-PC07", main, StringComparison.Ordinal);
            Assert.Contains(missing + " KV-PC07", main, StringComparison.Ordinal);
            Assert.DoesNotContain("read.", main, StringComparison.Ordinal);
            Assert.DoesNotContain("@18", main, StringComparison.Ordinal);
            Assert.DoesNotContain("@kvist.example", checks, StringComparison.Ordinal);
            if (sample.Kind == "monthly") Assert.DoesNotContain("@kvist.example", main, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Device_health_has_a_reason_and_an_action_in_both_reports(string language)
    {
        foreach (var sample in new[] { OneNumberReportFixture.Week(language, Version), OneNumberReportFixture.Month(language, Version) })
        {
            const string id = "WIN-026";
            var snapshot = sample with
            {
                OpenAtEnd = sample.OpenAtEnd.Select(o => o.CheckId == "WIN-008" ? o with { CheckId = id } : o).ToList(),
                Coverage = sample.Coverage with
                {
                    Rows = sample.Coverage.Rows.Select(r => r.CheckId == "WIN-008" ? r with { CheckId = id } : r).ToList(),
                },
            };
            var text = Body(ReportHtml.Render(snapshot));
            var risk = DeviceHealthTexts.Risks[id];
            Assert.Contains(language switch { "nb" => risk.Nb, "nn" => risk.Nn, _ => risk.En }, text, StringComparison.Ordinal);
            Assert.Contains(Texts.Recommendation(id, language), text, StringComparison.Ordinal);
            Assert.DoesNotContain("health.", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_portal_uses_the_document_counts_and_keeps_raw_events_for_the_weekly_trend()
    {
        var week = ReportSummary.From(OneNumberReportFixture.Week("en", Version));
        var month = ReportSummary.From(OneNumberReportFixture.Month("en", Version));
        Assert.Equal((7, 7), (week.Opened, month.Opened));
        Assert.NotNull(week.Period);
        Assert.NotNull(month.Period);
        Assert.Equal((7, 7, 2), (week.Period.NewFindings, week.Period.FromCheckChanges, week.Period.ConfirmedFixes));
        Assert.Equal(week.Period with { NewFindings = 14 }, month.Period);
        Assert.Equal((6, 7, 4, 11), (month.Period.FreshDevices, month.Period.Devices, month.Period.MissingAgents, month.Period.AteraPcs));
        Assert.Equal((38, 42), (month.FreshPairs, month.RequiredPairs));
        Assert.False(month.Period.NoAnswers);
        var old = ReportSummary.From(OneNumberReportFixture.Month("en", 17));
        Assert.Null(old.Period);
        Assert.DoesNotContain("period", System.Text.Json.JsonSerializer.Serialize(old), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_incomplete_month_names_the_first_observed_local_day_and_never_invents_an_inventory()
    {
        var sample = OneNumberReportFixture.Month("en", Version);
        var initial = new MonthlyDay(new DateOnly(2026, 11, 1), sample.Coverage with { Pairs = 0 });
        var first = new MonthlyDay(new DateOnly(2026, 11, 19), sample.Coverage);
        var month = sample with { Monthly = sample.Monthly! with { Days = [initial, first] }, AgentCoverage = null };
        var period = ReportSummary.From(month).Period!;
        Assert.Equal(first.Date, period.PartialFrom);
        Assert.Null(period.AteraPcs);
        Assert.Null(period.MissingAgents);
        Assert.Null(ReportSummary.From(sample).Period!.PartialFrom);
    }

    [Fact]
    public void A_change_during_the_week_is_not_an_extra_device_in_the_open_count()
    {
        var text = Body(ReportHtml.Render(OneNumberReportFixture.Week("en", Version)));
        Assert.Contains("0 critical issues and 17 warnings", text, StringComparison.Ordinal);
        Assert.Contains("7 new issues were recorded", text, StringComparison.Ordinal);
        Assert.Contains("a further 7 issues", text, StringComparison.Ordinal);
        Assert.Contains("6 of 7 PCs", text, StringComparison.Ordinal);
        Assert.Contains("4 of 11 PCs in Atera", text, StringComparison.Ordinal);
        Assert.Contains("Resolved – Outdated software: KV-PC06", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Monthly_totals_include_automatic_fixes_once_and_closures_do_not_sound_open()
    {
        var sample = PaperReportFixture.Month("en") with { SnapshotVersion = Version, Composition = null };
        var html = ReportHtml.Render(sample);
        var text = Body(html);
        Assert.Contains("15 Confirmed fixes Includes 5 resolved automatically", text, StringComparison.Ordinal);
        Assert.Contains("Resolved – Users can consent to applications", text, StringComparison.Ordinal);
        Assert.DoesNotContain("1 accounts", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ESU", text, StringComparison.Ordinal);
        Assert.DoesNotContain("person@example.test", html.Split("data-block=\"appendix\"")[0], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("weekly")]
    [InlineData("monthly")]
    public void No_fresh_results_never_get_a_positive_headline(string kind)
    {
        var week = PaperReportFixture.QuietWeek("en");
        var empty = week with
        {
            Kind = kind, SnapshotVersion = Version, Composition = null,
            Monthly = kind == "monthly" ? PaperReportFixture.Month("en").Monthly : null,
            Coverage = week.Coverage with { Rows = [], Pairs = 0, FreshPass = 0, CoverageAt = null, Compliance = null },
            Monitoring = null,
        };
        Assert.True(ReportSummary.From(empty).Period!.NoAnswers);
        var html = ReportHtml.Render(empty);
        Assert.Contains("hl-icon hl-warn", html, StringComparison.Ordinal);
        Assert.Contains("no recent results to confirm", Body(html), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hl-icon hl-good", html, StringComparison.Ordinal);
        Assert.DoesNotContain("No issues were open", Body(html), StringComparison.Ordinal);
        Assert.Contains("hl-icon hl-good", ReportHtml.Render(week with { SnapshotVersion = Version, Composition = null }), StringComparison.Ordinal);
    }

    [Fact]
    public void A_decision_is_visible_and_a_long_running_issue_keeps_its_year()
    {
        var sample = OneNumberReportFixture.Month("en", Version);
        var updated = sample with { OpenAtEnd = sample.OpenAtEnd.Select(o => o.CheckId == "WIN-007"
            ? o with { WorkflowState = "risk_accepted", OpenedAt = o.OpenedAt.AddYears(-1) } : o).ToList() };
        var text = Body(ReportHtml.Render(updated));
        Assert.Contains("Follow the recorded decision", text, StringComparison.Ordinal);
        Assert.Contains("2025", text, StringComparison.Ordinal);
    }
    [Fact]
    public void The_appendix_explains_ids_and_uses_the_customer_time_zone()
    {
        var sample = OneNumberReportFixture.Week("en", Version);
        var snapshot = sample with { OpenAtEnd = sample.OpenAtEnd.Select(o => o.CheckId switch
        {
            "WIN-007" => o with { Explanation = new FindingExplanation(3, sample.PeriodStart,
                [new AssessmentReason("rebootSince", "WIN-007", "2026-11-30 23:30")]) },
            "WIN-008" => o with { Explanation = new FindingExplanation(3, sample.PeriodStart,
                [new AssessmentReason("admin", "S-1-5-21-9999")]) },
            _ => o,
        }).ToList() };
        var text = Body(ReportHtml.Render(snapshot));
        Assert.Contains("Windows account or group identifier (SID) S-1-5-21-9999", text, StringComparison.Ordinal);
        Assert.Contains("Waiting for a restart since 1 Dec 2026 at 00:30", text, StringComparison.Ordinal);
    }
}
