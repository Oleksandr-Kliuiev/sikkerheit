using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class PilotExpansionReportTests
{
    [Theory]
    [InlineData("nb", "Avklar nødtilgang", "beviser ikke")]
    [InlineData("nn", "Avklar nødtilgang", "provar ikkje")]
    [InlineData("en", "Confirm emergency access", "do not establish")]
    public void Mfa_scope_explanation_guides_review_without_claiming_a_failed_sign_in(
        string language, string safeReview, string uncertainty)
    {
        var explanation = Texts.Explanation("""{"explanation":"m365-003.unknown.scope_review","arguments":{"excludedRoles":"1","emptyGroups":"2","unresolvedGroups":"0"}}""", language);
        Assert.Contains(safeReview, explanation, StringComparison.Ordinal);
        Assert.Contains(uncertainty, explanation, StringComparison.Ordinal);
        Assert.Contains("1", explanation, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void New_facts_are_bounded_localized_and_unknown_is_visible(string language)
    {
        var firewall = NativeReportFacts.Read("WIN-024", """{"rulesInspected":100,"broadManagementAllowCount":2,"unresolvedRuleCount":1,"complete":false}""", language);
        Assert.Equal(4, firewall.Count);
        Assert.All(firewall, fact => Assert.DoesNotContain("fact.", fact.Label));
        var update = NativeReportFacts.Read("MAC-010", """{"configurationVersion":null,"configurationInstalledAt":null,"payloadVersion":null,"payloadInstalledAt":null,"automaticSecurityUpdatesEnabled":null}""", language);
        Assert.Equal(5, update.Count); Assert.All(update, fact => Assert.False(string.IsNullOrEmpty(fact.Value)));
        var bundles = NativeReportFacts.Read("MAC-010", """{"configurationBundleVersion":"5368","payloadBundleVersion":null}""", language);
        Assert.Equal("5368", bundles.Single(f => f.Label == ReportTexts.Get("fact.xprotectBundleVersion", language)).Value);
        Assert.NotEqual(ReportTexts.Get("fact.xprotectVersion", language), ReportTexts.Get("fact.xprotectBundleVersion", language));
        Assert.NotEqual(ReportTexts.Get("fact.payloadVersion", language), ReportTexts.Get("fact.payloadBundleVersion", language));
        Assert.Equal(ReportTexts.Get("unknownValue", language), bundles.Single(f => f.Label == ReportTexts.Get("fact.payloadBundleVersion", language)).Value);
        foreach (var id in new[] { "WIN-024", "MAC-009", "MAC-010" })
        {
            Assert.NotEqual(id, Texts.Title(id, language)); Assert.NotEmpty(Texts.Recommendation(id, language));
        }
        var explanation = Texts.Explanation("""{"explanation":"m365-003.unknown.scope_review","arguments":{"excludedRoles":"1","emptyGroups":"2","unresolvedGroups":"0"}}""", language);
        Assert.DoesNotContain("{", explanation); Assert.DoesNotContain("m365-003.", explanation);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Credential_protection_report_keeps_configured_and_running_states_separate(string language)
    {
        var facts = NativeReportFacts.Read("WIN-025", """{"scope":"machine","lsaProtectionMode":"uefi_lock","lsaProtectionRunning":null,"wdigestUseLogonCredential":false}""", language);
        Assert.Equal(4, facts.Count);
        Assert.All(facts, fact => Assert.DoesNotContain("fact.", fact.Label));
        Assert.Equal(ReportTexts.Get("unknownValue", language), facts.Single(f => f.Label == ReportTexts.Get("fact.lsaRunning", language)).Value);
        Assert.NotEqual("WIN-025", Texts.Title("WIN-025", language));
        Assert.NotEmpty(Texts.Recommendation("WIN-025", language));
        Assert.DoesNotContain("uefi_lock", string.Join(' ', facts.Select(f => f.Value)));
    }
}
