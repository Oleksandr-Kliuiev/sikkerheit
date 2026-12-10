using System.Net;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>Snapshot v12 (INV-349): «Hva vi sjekker» lists every check switched on with its state at the end of the period.</summary>
public sealed class ChecklistReportTests
{
    private static string Visible(string html) => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(Regex.Replace(html, "<style>.*?</style>", "",
        RegexOptions.Singleline), "<[^>]+>", " ")), @"\s+", " ");

    private static ReportSnapshot Now(ReportSnapshot s) => s with { SnapshotVersion = ReportSnapshot.CurrentVersion };

    private static string Block(string html) => html.Split("data-block=\"checks\"><div")[1].Split("</section>")[0];

    [Theory]
    [InlineData("nb", "Hva vi sjekker", "PC-er")]
    [InlineData("nn", "Kva vi sjekkar", "PC-ar")]
    [InlineData("en", "What we check", "PCs")]
    public void Both_reports_list_every_check_with_its_state_by_default(string language, string title, string pcs)
    {
        foreach (var snapshot in new[] { Now(PaperReportFixture.BusyWeek(language)) with { Composition = null }, Now(PaperReportFixture.Month(language)) with { Composition = null } })
        {
            var html = ReportHtml.Render(snapshot);
            Assert.Empty(ReportHtml.MissingTranslations(snapshot));
            var block = Block(html);
            Assert.Contains(title, html, StringComparison.Ordinal);
            Assert.Contains(ReportTexts.Get("paper.checks.group." + ReportChecklist.Build(snapshot)[0].Group, language), block, StringComparison.Ordinal);
            // Every check switched on with a subject at the end of the period has a row, named as the portal names it.
            foreach (var line in ReportChecklist.Build(snapshot))
                Assert.Contains(Sikkerheit.Host.Assessment.CheckNames.Name(line.CheckId, language), Visible(block), StringComparison.Ordinal);
            Assert.Contains(pcs, Visible(block), StringComparison.Ordinal);
            // The customer pages carry no check ids and no account names.
            Assert.DoesNotMatch(@"\b(WIN|M365|SYS|MAC)-\d{3}\b", Visible(block));
            Assert.DoesNotContain("@", Visible(block), StringComparison.Ordinal);
            // The block stands right before the limits.
            // The stylesheet names blocks too: look for the sections themselves.
            var (checks, limits) = (html.IndexOf("data-block=\"checks\"><div", StringComparison.Ordinal), html.IndexOf("data-block=\"limits\"><div", StringComparison.Ordinal));
            Assert.True(checks > 0 && checks < limits, $"checks at {checks}, limits at {limits}");
        }
    }

    [Fact]
    public void An_unanswered_pair_is_unknown_and_a_fresh_deviation_outweighs_it()
    {
        var week = PaperReportFixture.BusyWeek("nb");
        foreach (var line in ReportChecklist.Build(week))
        {
            var rows = week.Coverage.Rows.Where(r => r.ActiveAtEnd && r.CheckId == line.CheckId && r.Category == "required").ToList();
            if (rows.Count == 0) continue;
            var anyFail = rows.Any(r => r is { Fresh: true, Result: "fail" });
            var allPass = rows.All(r => r is { Fresh: true, Result: "pass" });
            Assert.Equal(anyFail, line.State is "critical" or "warning");
            Assert.Equal(allPass, line.State == "ok");
        }
    }

    [Fact]
    public void Leaving_the_block_out_names_it_in_the_limits_only_from_v12()
    {
        var without = new ReportComposition([.. Sikkerheit.Host.Reports.ReportBlocks.Default("weekly").Blocks.Where(b => b.Id != "checks")]);
        var week = Now(PaperReportFixture.BusyWeek("nb")) with { Composition = without };
        Assert.Contains("Hva vi sjekker", Visible(ReportHtml.Render(week)), StringComparison.Ordinal);
        Assert.DoesNotContain("Hva vi sjekker", Visible(ReportHtml.Render(week with { SnapshotVersion = 11 })), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "Ingen data", "Vurderes ikke")]
    [InlineData("nn", "Ingen data", "Vurderast ikkje")]
    [InlineData("en", "No data", "Not assessed")]
    public void An_informational_check_without_data_is_not_shown_as_collecting(string language, string noData, string notAssessed)
    {
        var week = PaperReportFixture.BusyWeek(language) with { SnapshotVersion = ReportChecklist.DataVersion };
        var at = week.PeriodEnd.AddHours(-3);
        var rows = week.Coverage.Rows.Concat([
            new CoveragePair("organization", "org", week.OrganizationName, "SYS-006", "informational", null, null, "partial_data", at, false, false, true),
            new CoveragePair("device", "pc", "FJR-PC09", "WIN-008", "informational", null, null, null, at, false, false, true)]).ToList();
        var snapshot = week with { Coverage = week.Coverage with { Rows = rows }, Composition = null };
        var block = Visible(Block(ReportHtml.Render(snapshot)));
        Assert.Contains(noData, block, StringComparison.Ordinal);
        Assert.Contains(notAssessed, block, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("paper.checks.reason.notDelivered", language), block, StringComparison.Ordinal);
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        // The core check that is not assessed is in its area, before the recorded facts.
        var lines = ReportChecklist.Build(snapshot);
        Assert.Equal("pcs", lines.Single(l => l.CheckId == "WIN-008").Group);
        Assert.Equal("data", lines.Single(l => l.CheckId == "SYS-006").Group);
    }

    [Fact]
    public void From_v14_the_list_holds_the_assessed_checks_only()
    {
        var week = Now(PaperReportFixture.BusyWeek("nb"));
        var at = week.PeriodEnd.AddHours(-3);
        var rows = week.Coverage.Rows.Concat([
            new CoveragePair("organization", "org", week.OrganizationName, "SYS-006", "informational", null, null, "partial_data", at, false, false, true),
            new CoveragePair("device", "pc", "FJR-PC09", "WIN-011", "informational", null, null, null, at, false, false, true)]).ToList();
        var snapshot = week with { Coverage = week.Coverage with { Rows = rows }, Composition = null };
        Assert.Equal(16, snapshot.SnapshotVersion);
        var lines = ReportChecklist.Build(snapshot);
        Assert.DoesNotContain(lines, l => l.State is "info" or "nodata");
        Assert.DoesNotContain(lines, l => l.CheckId is "SYS-006" or "WIN-011");
        var block = Visible(Block(ReportHtml.Render(snapshot)));
        Assert.DoesNotContain("Vurderes ikke", block, StringComparison.Ordinal);
        Assert.DoesNotContain("Ingen data", block, StringComparison.Ordinal);
        // A report made as v13 keeps telling them apart.
        Assert.Contains(ReportChecklist.Build(snapshot with { SnapshotVersion = 13 }), l => l.CheckId == "SYS-006" && l.State == "nodata");
    }
}
