using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ReportExecutiveSummaryTests
{
    private static ReportSnapshot Snapshot(string language = "en")
    {
        var end = DateTimeOffset.Parse("2026-10-25T23:00:00Z");
        var start = DateTimeOffset.Parse("2026-10-18T22:00:00Z"); // Oslo week includes the DST fallback.
        var subject = new ReportSubject("device", "internal-key", "EXAMPLE-PC");
        var acceptedId = Guid.NewGuid();
        var suppressedId = Guid.NewGuid();
        var coverage = new CoverageResult(end, 2, 4, 1, 1, 1, 1, 0, 0, 0, 0, .5, .5, .25, 4, 2, .5,
            [new("device", "internal-key", "EXAMPLE-PC", "WIN-002", "required", "fail", "critical", null,
                end.AddHours(-2), true, true, true)]);
        return new(2, Guid.NewGuid(), Guid.NewGuid(), "Example customer", "Europe/Oslo", language, "2026-W43",
            start, end, end.AddHours(6), [2], new("not_connected", null, null, null, null, null), null, [], [],
            [new(Guid.NewGuid(), "WIN-001", subject, "warning", "new", end.AddDays(-1), true),
             new(Guid.NewGuid(), "WIN-002", subject, "critical", "in_progress", end.AddDays(-2), false),
             new(acceptedId, "WIN-009", subject, "critical", "risk_accepted", end.AddDays(-3), false),
             new(suppressedId, "WIN-005", subject, "warning", "suppressed", end.AddDays(-4), false)],
            [new(acceptedId, "WIN-009", subject, "risk_accepted", "Example: device replacement is planned", end.AddDays(30),
                "Example technician", end.AddDays(-3), true),
             new(suppressedId, "WIN-005", subject, "suppressed", "Example: alternative firewall is under review", end.AddDays(7),
                "Example technician", end.AddDays(-4), true)], [], coverage, false);
    }

    [Fact]
    public void Prioritizes_critical_findings_and_keeps_risk_decisions_out_of_action_suggestions()
    {
        var snapshot = Snapshot();
        var executive = ReportExecutiveSummary.From(snapshot);
        Assert.Equal(["WIN-002", "WIN-001"], executive.Priorities.Select(p => p.CheckId));
        Assert.Equal(1, executive.AcceptedRisks);
        Assert.Equal(1, executive.SuppressedIssues);
        Assert.Equal(2, ReportSummary.From(snapshot).OpenCritical);
        Assert.Equal(2, executive.FreshRequired);
        Assert.Equal(4, executive.Required);
        Assert.True(executive.ObservedInPeriod);
    }

    [Fact]
    public void Caps_action_groups_and_counts_the_remaining_checks_without_inventing_owners_or_dates()
    {
        var snapshot = Snapshot();
        snapshot = snapshot with { OpenAtEnd = Enumerable.Range(1, 6).Select(n => new ReportOpenFinding(Guid.NewGuid(),
            $"WIN-{n:000}", new("device", "device", "Example"), "warning", "new", snapshot.PeriodStart, true)).ToArray() };
        var executive = ReportExecutiveSummary.From(snapshot);
        Assert.Equal(3, executive.Priorities.Count);
        Assert.Equal(3, executive.AdditionalChecks);
        Assert.Equal(["WIN-001", "WIN-002", "WIN-003"], executive.Priorities.Select(p => p.CheckId));
    }

    [Fact]
    public void Empty_and_informational_snapshots_do_not_imply_that_security_has_passed()
    {
        var snapshot = Snapshot() with { OpenAtEnd = [], M365AssessmentDisabled = true,
            Coverage = Snapshot().Coverage with { Pairs = 0, FreshPass = 0, FreshFail = 0, Rows = [], Informational = 1 } };
        var executive = ReportExecutiveSummary.From(snapshot);
        Assert.False(executive.ObservedInPeriod);
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("No required check points", html, StringComparison.Ordinal);
        Assert.Contains("does not confirm", html, StringComparison.Ordinal);
        Assert.Contains("No observations from this period", html, StringComparison.Ordinal);
        Assert.Contains("not actively connected", html, StringComparison.Ordinal);
        snapshot = snapshot with { InformationalChecks = [new("WIN-011", new("device", "device", "Example"),
            snapshot.PeriodEnd, "Outside the period")] };
        Assert.False(ReportExecutiveSummary.From(snapshot).ObservedInPeriod);
        snapshot = snapshot with { InformationalChecks = [snapshot.InformationalChecks[0] with { ObservedAt = snapshot.PeriodStart }] };
        Assert.True(ReportExecutiveSummary.From(snapshot).ObservedInPeriod);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Renders_the_executive_section_before_the_technical_details_in_each_language(string language)
    {
        var snapshot = Snapshot(language);
        var html = ReportHtml.Render(snapshot);
        Assert.Contains(ReportTexts.Get("executive.title", language), html, StringComparison.Ordinal);
        Assert.True(html.IndexOf("class=\"executive\"", StringComparison.Ordinal)
            < html.IndexOf("class=\"technical-details\"", StringComparison.Ordinal));
        Assert.DoesNotContain("internal-key", html, StringComparison.Ordinal);
        var output = Environment.GetEnvironmentVariable("SIKKERHEIT_EXECUTIVE_REPORT_ROOT");
        if (output is not null) File.WriteAllText(Path.Combine(output, "executive-" + language + ".html"), html);
    }
}
