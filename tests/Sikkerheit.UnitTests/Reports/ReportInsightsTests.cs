using System.Text.Json;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ReportInsightsTests
{
    private const string Summary = """
        {"period":{"newFindings":9,"confirmedFixes":4},"openCritical":2,"openWarning":3,"freshPairs":4,"requiredPairs":5}
        """;

    [Fact]
    public void Only_comparable_counts_are_used_and_periods_cross_dst_in_the_customer_zone()
    {
        var month = OneNumberReportFixture.Month("en", 19);
        var dates = ReportInsights.Periods(month);
        Assert.Equal(month.PeriodStart, dates[0].End);
        Assert.Equal(TimeSpan.FromHours(31 * 24 + 1), dates[0].End - dates[0].Start);
        var missing = ReportInsights.Create(month, ["""{"opened":1,"verified":10}""", null, "{}"]);
        Assert.Null(missing.Previous);
        Assert.All(missing.History, point => Assert.Null(point.Critical));
        var first = ReportHtml.Render(month with { Insights = missing });
        Assert.Contains("No comparable figures", first, StringComparison.Ordinal);
        Assert.Contains("No figures are available", first, StringComparison.Ordinal);
        var older = ReportHtml.Render(month with { SnapshotVersion = 18, Insights = missing });
        Assert.Equal(ReportHtml.Render(month with { SnapshotVersion = 18 }), older);
        var week = OneNumberReportFixture.Week("en", 19);
        Assert.Equal(week.PeriodStart, Assert.Single(ReportInsights.Periods(week)).End);
        Assert.Empty(ReportInsights.Create(week, [Summary]).History);
    }

    [Fact]
    public void Reopenings_count_unique_issues_and_maintenance_requires_a_current_failing_pair()
    {
        var s = OneNumberReportFixture.Week("en", 19);
        var open = s.OpenAtEnd[0] with { CheckId = "WIN-026", NewInPeriod = true };
        var reopened = new ReportEvent(open.FindingId, open.CheckId, open.Subject, "reopened", "source_change", "warning", open.OpenedAt);
        var row = new CoveragePair(open.Subject.Type, open.Subject.Key, open.Subject.Name, open.CheckId, "required",
            "fail", "warning", null, open.OpenedAt, true, true, true);
        s = s with { OpenAtEnd = [open], Events = [reopened, reopened, reopened with { FindingId = Guid.NewGuid(), Cause = "policy_change" }],
            Coverage = s.Coverage with { Rows = [row] } };
        var data = ReportInsights.Create(s, [Summary]);
        Assert.Equal(new ReturningIssue("WIN-026", 1, 1, open.OpenedAt), Assert.Single(data.Returned));
        Assert.Equal(1, data.Drives);
        Assert.Equal(0, ReportInsights.Create(s with { Coverage = s.Coverage with { Rows = [row with { Fresh = false }] } }, []).Drives);
        Assert.Equal(0, ReportInsights.Create(s with { OpenAtEnd = [open with { NewInPeriod = false }] }, []).Drives);
        Assert.Equal(0, Assert.Single(ReportInsights.Create(s with { OpenAtEnd = [] }, []).Returned).StillOpen);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Frozen_history_survives_serialization_in_both_documents(string language)
    {
        foreach (var s in new[] { OneNumberReportFixture.Month(language, 19), OneNumberReportFixture.Week(language, 19) })
        {
            var e = s.Events.First(row => row.EventType == "opened");
            var source = s with { Events = s.Events.Select(row => row == e ? row with { EventType = "reopened" } : row).ToArray() };
            var data = ReportInsights.Create(source, [Summary, null, Summary, null, null, null, null, null, null, null, null, Summary]);
            Assert.Equal(new PreviousChanges(9, 4), data.Previous);
            if (s.Kind == "monthly")
            {
                Assert.False(data.History.Single(p => p.MonthsAgo == 3).Complete);
                Assert.Null(data.History.Single(p => p.MonthsAgo == 6).Critical);
                Assert.Equal(2, data.History.Single(p => p.MonthsAgo == 12).Critical);
            }
            var frozen = source with { Insights = data };
            var html = ReportHtml.Render(frozen);
            Assert.Equal(html, ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(ApiJson.Serialize(frozen), ApiJson.Options)!));
            Assert.Contains("class=\"insights\"", html, StringComparison.Ordinal);
            Assert.DoesNotContain("ins.returned", html, StringComparison.Ordinal);
            if (language == "en") Assert.Contains("Issues that returned", html, StringComparison.Ordinal);
            if (Environment.GetEnvironmentVariable("SIKKERHEIT_CARE_SAMPLES") is { Length: > 0 } path)
                File.WriteAllText(Path.Combine(path, $"{s.Kind}-{language}.html"), html);
        }
    }
}
