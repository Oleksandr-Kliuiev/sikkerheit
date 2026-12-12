using System.Net;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ResponsiveReportTests
{
    [Theory]
    [InlineData("en", "weekly")][InlineData("nb", "weekly")][InlineData("nn", "weekly")]
    [InlineData("en", "monthly")][InlineData("nb", "monthly")][InlineData("nn", "monthly")]
    public void New_reports_have_keyboard_scroll_regions_and_localized_hints_without_untrusted_markup(string language, string kind)
    {
        var snapshot = MonthlyReportFixture.Snapshot("travel", language) with
        { SnapshotVersion = 6, Kind = kind, OrganizationName = "<table>Untrusted name</table>" };
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("class=\"table-scroll\" tabindex=\"0\" role=\"region\"", html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("tableScrollHint", language), WebUtility.HtmlDecode(html), StringComparison.Ordinal);
        Assert.Contains("min-width: 600px", html, StringComparison.Ordinal);
        Assert.Contains(".table-scroll { overflow: visible; border: 0;", html, StringComparison.Ordinal);
        Assert.Contains("&lt;table&gt;Untrusted name&lt;/table&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<table>Untrusted name</table>", html, StringComparison.Ordinal);
        if (kind == "monthly") Assert.DoesNotContain("class=\"table-wrap\"", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1)][InlineData(2)][InlineData(3)][InlineData(4)][InlineData(5)]
    public void Older_snapshot_versions_keep_the_original_styles_and_markup(int version)
    {
        var snapshot = MonthlyReportFixture.Snapshot("travel") with { SnapshotVersion = version };
        var html = ReportHtml.Render(snapshot);
        Assert.DoesNotContain("class=\"table-scroll\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain(".table-frame", html, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("tableScrollHint", "en"), html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", true)]
    [InlineData("nn", false)]
    [InlineData("en", true)]
    public void Current_tables_have_localized_mobile_labels_and_keep_the_paper_layout(string language, bool monthly)
    {
        var source = monthly ? PaperReportFixture.Month(language) : PaperReportFixture.BusyWeek(language);
        var html = ReportHtml.Render(source with { SnapshotVersion = 17, Composition = null });
        Assert.Contains("@media screen and (max-width: 720px)", html);
        Assert.Contains("class=\"table-frame table-cards\"", html);
        Assert.Contains("data-label=\"", html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("table-cards", ReportHtml.Render(source with { SnapshotVersion = 16, Composition = null }));
    }
}
