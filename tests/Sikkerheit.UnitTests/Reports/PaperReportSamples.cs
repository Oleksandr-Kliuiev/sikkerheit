using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>Writes the block report samples to a folder for reading and layout checks (set SIKKERHEIT_PAPER_REPORT_ROOT).</summary>
public sealed class PaperReportSamples
{
    [Fact]
    public void Samples_are_written_on_request()
    {
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_PAPER_REPORT_ROOT") is not { Length: > 0 } root) return;
        Directory.CreateDirectory(root);
        foreach (var language in new[] { "nb", "nn", "en" })
        {
            File.WriteAllText(Path.Combine(root, $"weekly-busy-{language}.html"), ReportHtml.Render(PaperReportFixture.BusyWeek(language)));
            File.WriteAllText(Path.Combine(root, $"weekly-quiet-{language}.html"), ReportHtml.Render(PaperReportFixture.QuietWeek(language)));
            File.WriteAllText(Path.Combine(root, $"monthly-default-{language}.html"), ReportHtml.Render(PaperReportFixture.Month(language)));
            File.WriteAllText(Path.Combine(root, $"monthly-trimmed-{language}.html"), ReportHtml.Render(PaperReportFixture.Month(language, PaperReportFixture.Trimmed())));
            File.WriteAllText(Path.Combine(root, $"weekly-draft-{language}.html"), ReportHtml.Render(PaperReportFixture.BusyWeek(language), draft: true));
            File.WriteAllText(Path.Combine(root, $"monthly-all-{language}.html"), ReportHtml.Render(PaperReportFixture.Month(language, PaperReportFixture.AllBlocks())));
        }
    }
}
