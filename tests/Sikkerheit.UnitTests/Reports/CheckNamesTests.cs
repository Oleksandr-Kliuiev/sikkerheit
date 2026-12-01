using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// One name per check: from snapshot v9 the reports call a check what the portal calls it (check.&lt;id&gt; in the
/// portal's dictionaries), so a technician and a customer never see two names for the same control. Reports delivered
/// before v9 keep their names.
/// </summary>
public sealed class CheckNamesTests
{
    private static readonly DateTimeOffset At = DateTimeOffset.Parse("2026-11-04T11:00:00Z");

    private static Dictionary<string, string> Portal(string language) =>
        JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(RepoPaths.Root, "src", "Portal", "src", "i18n", language + ".json")))!;

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void The_report_names_are_the_portal_names(string language)
    {
        var portal = Portal(language).Where(pair => pair.Key.StartsWith("check.", StringComparison.Ordinal))
            .ToDictionary(pair => pair.Key["check.".Length..], pair => pair.Value, StringComparer.Ordinal);
        var different = portal.Keys.Union(CheckNames.Ids).Order(StringComparer.Ordinal)
            .Where(id => !portal.TryGetValue(id, out var name) || !CheckNames.Has(id) || CheckNames.Name(id, language) != name)
            .Select(id => $"{id}: server «{(CheckNames.Has(id) ? CheckNames.Name(id, language) : "—")}», portal «{portal.GetValueOrDefault(id, "—")}»")
            .ToArray();
        Assert.Empty(different);
    }

    [Fact]
    public void Every_catalog_check_has_a_name_in_every_language()
    {
        Assert.All(Catalog.Checks, check => Assert.True(CheckNames.Has(check.CheckId), check.CheckId));
        foreach (var language in new[] { "nb", "nn", "en" })
            Assert.All(CheckNames.Ids, id => Assert.False(string.IsNullOrWhiteSpace(CheckNames.Name(id, language)), $"{language} {id}"));
    }

    /// <summary>A name is a topic. «MFA påkrevd for alle» next to a finding that says MFA is not required reads as a
    /// contradiction, and «revisjon» is the half-year security revision, not Windows audit logging.</summary>
    [Fact]
    public void Names_are_topics_not_claims()
    {
        string[] claims = ["påkrevd", "påkravd", "kravd", "blokkert", "bekreftet", "stadfesta", "ferske", "venter på", "ventar på",
            "med oppdateringer", "revisjon", "required for", "blocked", "verified", "fresh data", "in servicing"];
        var found = CheckNames.Ids
            .SelectMany(id => new[] { "nb", "nn", "en" }.Select(language => (id, language, name: CheckNames.Name(id, language))))
            .Where(row => claims.Any(claim => row.name.Contains(claim, StringComparison.OrdinalIgnoreCase)))
            .Select(row => $"{row.id} {row.language}: {row.name}")
            .ToArray();
        Assert.Empty(found);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void A_new_report_uses_the_portal_names_and_current_titles(string language)
    {
        var html = ReportHtml.Render(PaperReportFixture.BusyWeek(language));
        // A row names the problem by its title and the check by the portal's name, with the id for the technician.
        Assert.Contains(Texts.Title("WIN-002", language), html, StringComparison.Ordinal);
        Assert.Contains(CheckNames.Name("WIN-002", language) + " (WIN-002)", html, StringComparison.Ordinal);
        if (language != "en") Assert.DoesNotContain("revisjon", html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void A_report_delivered_before_v9_keeps_its_names(string language)
    {
        var html = ReportHtml.Render(Snapshot(ReportNames.OneNameVersion - 1, language));
        Assert.Contains(ReportTexts.Get("information.WIN-010", language), html, StringComparison.Ordinal);
        Assert.Contains(Texts.Title("WIN-002", language), html, StringComparison.Ordinal);
        Assert.Contains(language switch
        {
            "nn" => "Påkravd tryggingsrevisjon er ikkje aktiv",
            "en" => "Required security auditing is not active",
            _ => "Påkrevd sikkerhetsrevisjon er ikke aktiv",
        }, html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_csv_of_an_older_report_keeps_the_delivered_title()
    {
        var older = System.Text.Encoding.UTF8.GetString(ReportCsv.Render(Snapshot(ReportNames.OneNameVersion - 1, "nb")));
        var current = System.Text.Encoding.UTF8.GetString(ReportCsv.Render(Snapshot(ReportSnapshot.CurrentVersion, "nb")));
        Assert.Contains("Påkrevd sikkerhetsrevisjon er ikke aktiv", older, StringComparison.Ordinal);
        Assert.Contains("Påkrevd sikkerhetslogging er ikke slått på", current, StringComparison.Ordinal);
    }

    private static ReportSnapshot Snapshot(int version, string language)
    {
        var pc = new ReportSubject("device", "pc-1", "PC-01");
        ReportInformation[] information = [new("WIN-010", pc, At.AddHours(-2), "Synthetic join state")];
        var coverage = new CoverageResult(At, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, null, null, null, 0, 0, null, []);
        return new ReportSnapshot(version, Guid.NewGuid(), Guid.NewGuid(), "Example", "Europe/Oslo", language,
            "2026-W45", At.AddDays(-7), At, At, [1], new("not_connected", null, null, null, null, null),
            null, [], [], [new ReportOpenFinding(Guid.NewGuid(), "WIN-019", pc, "warning", "new", At.AddDays(-3), true)], [],
            [new ReportUnavailable("WIN-002", "unsupported", 1)], coverage, false, information);
    }
}
