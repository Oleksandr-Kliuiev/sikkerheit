using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class AllChecksInformationalReportTests
{
    [Theory]
    [InlineData("nb", "weekly")]
    [InlineData("nn", "weekly")]
    [InlineData("en", "weekly")]
    [InlineData("nb", "monthly")]
    [InlineData("nn", "monthly")]
    [InlineData("en", "monthly")]
    public void Every_catalog_check_has_a_specific_title_in_the_technical_report(string language, string kind)
    {
        var at = DateTimeOffset.Parse("2026-10-28T11:00:00Z");
        var rows = Catalog.Checks.Select(c => new ReportInformation(c.CheckId,
            new(c.SubjectType, "private-subject", "Synthetic"), at.AddMinutes(-1), "Synthetic explanation " + c.CheckId)).ToArray();
        var coverage = new CoverageResult(at, 1, 0, 0, 0, 0, 0, 0, rows.Length, 0, 0, null, null, null, 0, 0, null, []);
        var snapshot = new ReportSnapshot(2, Guid.NewGuid(), Guid.NewGuid(), "Example", "Europe/Oslo", language,
            "2026-W44", at.AddDays(-7), at, at, [1], new("not_connected", null, null, null, null, null),
            null, [], [], [], [], [], coverage, false, rows, Kind: kind);
        if (kind == "monthly") snapshot = MonthlyReportFixture.Snapshot("rolig", language) with { InformationalChecks = rows };
        var html = ReportHtml.Render(snapshot);
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        foreach (var row in rows)
        {
            Assert.True(ReportTexts.Has("information." + row.CheckId), row.CheckId);
            Assert.Contains(snapshot.SnapshotVersion >= ReportNames.OneNameVersion ? Sikkerheit.Host.Assessment.CheckNames.Name(row.CheckId, language)
                : ReportTexts.Get("information." + row.CheckId, language), html, StringComparison.Ordinal);
            Assert.Contains("Synthetic explanation " + row.CheckId, html, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("private-subject", html, StringComparison.Ordinal);
    }
}
