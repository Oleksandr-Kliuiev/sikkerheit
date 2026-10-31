using System.Text;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class MfaPresentationTests
{
    [Theory]
    [InlineData("nb", "MFA-dekning kan ikke bekreftes", "avklar nødtilgang")]
    [InlineData("nn", "MFA-dekning kan ikkje stadfestast", "avklar nødtilgang")]
    [InlineData("en", "MFA coverage cannot be confirmed", "confirm emergency access")]
    public void Unknown_mfa_coverage_has_actionable_cautious_report_guidance(string language, string uncertain, string action)
    {
        var end = DateTimeOffset.Parse("2026-10-27T12:00:00Z");
        var snapshot = new ReportSnapshot(2, Guid.NewGuid(), Guid.NewGuid(), "Example", "Europe/Oslo", language,
            "2026-W44", end.AddDays(-1), end, end, [4], new("active", null, null, null, true, end), null, [], [], [], [],
            [new("M365-003", "enforcement_unconfirmed", 1)],
            new(end, 4, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, []), false, [], false);
        var html = ReportHtml.Render(snapshot);
        Assert.Contains(uncertain, html, StringComparison.Ordinal);
        Assert.Contains(action, html, StringComparison.Ordinal);
        Assert.DoesNotContain(uncertain, ReportHtml.Render(snapshot with { Unavailable = [new("M365-004", "enforcement_unconfirmed", 1)] }), StringComparison.Ordinal);
        Assert.DoesNotContain(uncertain, Encoding.UTF8.GetString(ReportCsv.Render(snapshot)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb", "Registrering av MFA-metoder for administratorer", "Krav om MFA ved pålogging", "Administrator uten registrert MFA-metode", "MFA er ikke påkrevd for alle brukere")]
    [InlineData("nn", "Registrering av MFA-metodar for administratorar", "Krav om MFA ved innlogging", "Administrator utan registrert MFA-metode", "MFA er ikkje kravd for alle brukarar")]
    [InlineData("en", "MFA method registration for administrators", "MFA enforcement at sign-in", "Administrator without a registered MFA method", "MFA is not required for all users")]
    public void Html_and_csv_do_not_claim_absent_mfa_or_confirmed_enforcement_failure(
        string language, string adminTitle, string enforcementTitle, string misleadingAdmin, string misleadingEnforcement)
    {
        var end = DateTimeOffset.Parse("2026-10-27T12:00:00Z");
        var snapshot = new ReportSnapshot(2, Guid.NewGuid(), Guid.NewGuid(), "Example", "Europe/Oslo", language,
            "2026-W44", end.AddDays(-1), end, end, [4], new("active", null, null, null, true, end), null, [], [],
            [new(Guid.NewGuid(), "M365-002", new("user", "admin", "admin@example.test"), "critical", "new", end.AddHours(-1), true)], [],
            [new("M365-003", "enforcement_unconfirmed", 1)],
            new(end, 4, 2, 0, 1, 0, 1, 0, 0, 0, 0, .5, 0, 0, 2, 1, .5, []), false, [], false);
        var html = ReportHtml.Render(snapshot);
        var csv = Encoding.UTF8.GetString(ReportCsv.Render(snapshot));
        Assert.Contains(adminTitle, html, StringComparison.Ordinal);
        Assert.Contains(enforcementTitle, html, StringComparison.Ordinal);
        Assert.Contains(adminTitle, csv, StringComparison.Ordinal);
        Assert.DoesNotContain(misleadingAdmin, html, StringComparison.Ordinal);
        Assert.DoesNotContain(misleadingAdmin, csv, StringComparison.Ordinal);
        Assert.DoesNotContain(misleadingEnforcement, html, StringComparison.Ordinal);
        Assert.Contains("FIDO2/passkey", html, StringComparison.Ordinal);
        Assert.Contains("Microsoft Authenticator", html, StringComparison.Ordinal);
        Assert.Equal(adminTitle, Texts.Title("M365-002", language)); // Same title is used by portal DTOs.
    }
}
