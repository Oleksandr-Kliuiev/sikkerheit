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
            // The reports as the service makes them now: the current snapshot with the default composition.
            var current = ReportSnapshot.CurrentVersion;
            File.WriteAllText(Path.Combine(root, $"weekly-current-{language}.html"),
                ReportHtml.Render(PaperReportFixture.BusyWeek(language) with { SnapshotVersion = current, Composition = null }));
            File.WriteAllText(Path.Combine(root, $"monthly-current-{language}.html"),
                ReportHtml.Render(PaperReportFixture.Month(language) with { SnapshotVersion = current, Composition = null }));
        }
    }

    /// <summary>
    /// Renders a saved report snapshot (SIKKERHEIT_RENDER_SNAPSHOT) as delivered and as the current snapshot version would render it, into
    /// SIKKERHEIT_PAPER_REPORT_ROOT: for reading a real report after a change of wording, without a service.
    /// </summary>
    [Fact]
    public void A_saved_snapshot_is_rendered_on_request()
    {
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_RENDER_SNAPSHOT") is not { Length: > 0 } path
            || Environment.GetEnvironmentVariable("SIKKERHEIT_PAPER_REPORT_ROOT") is not { Length: > 0 } root) return;
        Directory.CreateDirectory(root);
        var snapshot = System.Text.Json.JsonSerializer.Deserialize<ReportSnapshot>(File.ReadAllText(path), Sikkerheit.Host.Platform.ApiJson.Options)!;
        var name = Path.GetFileNameWithoutExtension(path);
        File.WriteAllText(Path.Combine(root, $"{name}-v{snapshot.SnapshotVersion}.html"), ReportHtml.Render(snapshot));
        File.WriteAllText(Path.Combine(root, $"{name}-v{ReportSnapshot.CurrentVersion}.html"),
            ReportHtml.Render(snapshot with { SnapshotVersion = ReportSnapshot.CurrentVersion }));
    }
}
