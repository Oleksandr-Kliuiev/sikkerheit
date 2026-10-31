using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class SystemInformationReportTests
{
    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Informational_system_checks_render_neutral_names_and_escaped_explanations(string language)
    {
        var at = DateTimeOffset.Parse("2026-10-28T11:00:00Z");
        var rows = Enumerable.Range(1, 9).Select(i => new ReportInformation($"SYS-{i:000}",
            new("device", "private-key", "LAB"), at, $"Synthetic evidence {i} <unsafe>")).ToArray();
        var coverage = new CoverageResult(at, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, null, null, null, 0, 0, null, []);
        var snapshot = new ReportSnapshot(2, Guid.NewGuid(), Guid.NewGuid(), "Example", "Europe/Oslo", language,
            "2026-W44", at.AddDays(-7), at, at, [1], new("not_connected", null, null, null, null, null),
            null, [], [], [], [], [], coverage, false, rows);
        var html = ReportHtml.Render(snapshot);
        Assert.Contains(ReportTexts.Get("systemChecks", language), html, StringComparison.Ordinal);
        foreach (var row in rows)
        {
            Assert.True(ReportTexts.Has("information." + row.CheckId));
            Assert.Contains(ReportTexts.Get("information." + row.CheckId, language), html, StringComparison.Ordinal);
            Assert.Contains($"Synthetic evidence {int.Parse(row.CheckId[4..])} &lt;unsafe&gt;", html, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("<unsafe>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("private-key", html, StringComparison.Ordinal);
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        var legacy = ReportHtml.Render(snapshot with { InformationalChecks = null });
        Assert.DoesNotContain(ReportTexts.Get("systemChecks", language), legacy, StringComparison.Ordinal);
    }
    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Monthly_technical_appendix_includes_informational_system_checks(string language)
    {
        var snapshot = MonthlyReportFixture.Snapshot("rolig", language);
        var information = new ReportInformation("SYS-001", new("device", "private-key", "LAB"),
            snapshot.PeriodEnd.AddMinutes(-1), "Synthetic system observation");
        var html = ReportHtml.Render(snapshot with { InformationalChecks = [information] });
        Assert.Contains("Synthetic system observation", html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("information.SYS-001", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain("private-key", html, StringComparison.Ordinal);
    }

}
