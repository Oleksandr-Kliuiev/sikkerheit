using System.Text;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ReportOutcomeTests
{
    [Theory]
    [InlineData("nb", false)]
    [InlineData("nn", true)]
    [InlineData("en", true)]
    [InlineData("en", false)]
    public void Returns_and_short_lived_resolutions_are_not_new_issues_or_completed_work(string lang, bool month)
    {
        var s = month ? OneNumberReportFixture.Month(lang, 21) : OneNumberReportFixture.Week(lang, 21);
        var issue = s.OpenAtEnd[0] with { CheckId = "SYS-004", Subject = new("organization", "org", null), NewInPeriod = true };
        var events = new List<ReportEvent>();
        void Add(Guid id, string type, string cause = "source_change") =>
            events.Add(new(id, issue.CheckId, issue.Subject, type, cause, "warning", s.PeriodStart.AddMinutes(events.Count + 1)));
        for (var i = 0; i < 97; i++)
        {
            Add(issue.FindingId, "resolved");
            Add(issue.FindingId, "reopened");
        }
        var stable = Guid.NewGuid();
        Add(stable, "resolved");
        Add(stable, "reopened");
        Add(stable, "resolved");
        var changed = Guid.NewGuid();
        Add(changed, "opened");
        Add(changed, "resolved");
        Add(changed, "reopened");
        Add(changed, "resolved", "policy_change");
        var byPolicy = issue with { FindingId = Guid.NewGuid(), CheckId = "SYS-005" };
        Add(byPolicy.FindingId, "opened", "rule_change");
        s = s with { OpenAtEnd = [issue, byPolicy], Events = events };
        var facts = new ReportFacts(s);
        Assert.Equal(changed, Assert.Single(facts.New).FindingId);
        Assert.Equal(3, facts.Returned.Count);
        Assert.Equal(byPolicy, Assert.Single(facts.OpenedByChange));
        Assert.Equal(changed, Assert.Single(facts.Closed).FindingId);
        Assert.Equal(events.Last(e => e.FindingId == stable), Assert.Single(facts.Improved).Event);
        var summary = ReportSummary.From(s);
        Assert.Equal(1, summary.Opened);
        Assert.Equal(1, summary.Verified);
        Assert.Equal(1, summary.Period!.NewFindings);
        Assert.Equal(1, summary.Period.ConfirmedFixes);
        Assert.Equal(3, summary.Period.ReturnedFindings);
        Assert.Empty(ReportHtml.MissingTranslations(s));
        Assert.Contains("</html>", ReportHtml.Render(s), StringComparison.OrdinalIgnoreCase);
        var archived = ReportSummary.From(s with { SnapshotVersion = 20 });
        Assert.Equal(100, archived.Opened);
        Assert.Equal(100, archived.Verified);
        Assert.Null(archived.Period!.ReturnedFindings);
        Assert.Null(ReportInsights.Create(s, ["""{"period":{"newFindings":101,"confirmedFixes":97}}"""]).Previous);
    }

    [Fact]
    public void A_stale_failure_remains_open_but_is_not_fresh_and_the_csv_marks_returns()
    {
        var s = OneNumberReportFixture.Week("en", 21);
        var issue = s.OpenAtEnd[0] with { NewInPeriod = true, Severity = "critical", LastFailureAt = s.PeriodStart.AddDays(-5) };
        var reopened = new ReportEvent(issue.FindingId, issue.CheckId, issue.Subject, "reopened", "source_change", "critical", s.PeriodStart);
        var pair = new CoveragePair(issue.Subject.Type, issue.Subject.Key, null, issue.CheckId, "required", "fail",
            "critical", null, issue.LastFailureAt, false, false, true);
        s = s with { Events = [reopened], OpenAtEnd = [issue], Coverage = s.Coverage with { Rows = [pair] } };
        var summary = ReportSummary.From(s);
        Assert.Equal(1, summary.OpenCritical);
        Assert.Equal(1, summary.Period!.UnconfirmedCritical);
        Assert.Equal(1, summary.Period.UnconfirmedOpen);
        Assert.Contains("need a fresh check", ReportHtml.Render(s), StringComparison.Ordinal);
        Assert.Contains(";No;No;", Encoding.UTF8.GetString(ReportCsv.Render(s)), StringComparison.Ordinal);
        var fresh = s with { Coverage = s.Coverage with { Rows = [pair with { Fresh = true }] } };
        Assert.Equal(0, ReportSummary.From(fresh).Period!.UnconfirmedOpen);
    }

    [Fact]
    public void Only_the_connection_effective_before_the_period_end_is_shown()
    {
        var end = DateTimeOffset.UtcNow;
        var c = new TenantConnection { Status = "active", EntraTenantId = Guid.NewGuid(), ConnectedAt = end };
        Assert.Equal("not_connected", TenantConnections.StatusAt(c, end));
        c.ConnectedAt = end.AddMinutes(1);
        Assert.Equal("not_connected", TenantConnections.StatusAt(c, end));
        c.ConnectedAt = end.AddDays(-7);
        c.Status = "disconnected";
        c.DisconnectedAt = end.AddDays(1);
        Assert.Equal("active", TenantConnections.StatusAt(c, end));
        Assert.Equal("disconnected", TenantConnections.StatusAt(c, end.AddDays(2)));
    }
}
