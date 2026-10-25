using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class NativeReportHtmlTests
{
    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Platforms_are_separate_facts_are_escaped_and_legacy_rows_without_facts_still_render(string language)
    {
        var at = DateTimeOffset.Parse("2026-10-18T22:00:00Z");
        var id = Guid.NewGuid().ToString();
        var rows = new[] {
            new ReportInformation("WIN-018",new("device",id,null),at,"Saved explanation",[new("<script>label</script>","<b>fact</b>\u202E")]),
            new ReportInformation("MAC-002",new("device",id,"MAC-LAB"),at,"Saved FileVault explanation"),
            new ReportInformation("LIN-003",new("device",id,"LIN-LAB"),at,"Saved Linux firewall scope"),
        };
        var coverage = new CoverageResult(at,2,0,0,0,0,0,0,2,0,0,null,null,null,0,0,null,[]);
        var snapshot = new ReportSnapshot(2,Guid.NewGuid(),Guid.NewGuid(),"Synthetic native report","Europe/Oslo",language,
            "2026-W42",at.AddDays(-7),at,at.AddHours(1),[2],new("not_connected",null,null,null,null,null),null,[],[],[],[],[],coverage,false,rows);
        var html=ReportHtml.Render(snapshot);
        Assert.Contains("<h2>macOS</h2>",html,StringComparison.Ordinal);
        Assert.Contains("<h2>Linux</h2>",html,StringComparison.Ordinal);
        Assert.Contains("Saved Linux firewall scope",html,StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("information.WIN-018",language),html,StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("windowsNone",language),html,StringComparison.Ordinal);
        Assert.Contains("Saved FileVault explanation",html,StringComparison.Ordinal);
        Assert.DoesNotContain("<script>",html,StringComparison.Ordinal); Assert.DoesNotContain("<b>fact",html,StringComparison.Ordinal);
        Assert.Contains("&lt;b&gt;fact&lt;/b&gt;",html,StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E",html,StringComparison.Ordinal);Assert.DoesNotContain(id,html,StringComparison.Ordinal);
        var windows=html.IndexOf("<h2>Windows</h2>",StringComparison.Ordinal);var mac=html.IndexOf("<h2>macOS</h2>",StringComparison.Ordinal);
        Assert.True(html.IndexOf("WIN-018",StringComparison.Ordinal)>windows && html.IndexOf("WIN-018",StringComparison.Ordinal)<mac);
        Assert.True(html.IndexOf("MAC-002",StringComparison.Ordinal)>mac);
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        Assert.Contains(ReportTexts.Get("source.windows",language),html,StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("source.macos",language),html,StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("source.linux",language),html,StringComparison.Ordinal);
        Assert.DoesNotContain("Results are based on data read from Microsoft 365",html,StringComparison.Ordinal);
    }
}
