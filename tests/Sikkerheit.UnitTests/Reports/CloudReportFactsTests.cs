using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class CloudReportFactsTests
{
    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Cloud_summaries_distinguish_missing_empty_and_partial_and_never_copy_identities(string language)
    {
        var missing = NativeReportFacts.Read("M365-008", "{}", language);
        Assert.All(missing, fact => Assert.Equal(ReportTexts.Get("unknownValue", language), fact.Value));
        var empty = NativeReportFacts.Read("M365-008", """{"complete":false,"devices":[]}""", language);
        Assert.Equal("0", empty[0].Value);
        Assert.Equal(ReportTexts.Get("no", language), empty[1].Value);
        Assert.Equal(ReportTexts.Get("fact.cloudSourceComplete", language), empty[1].Label);
        var apps = NativeReportFacts.Read("M365-012", """{"complete":true,"applications":[{"id":"private-id","secretText":"private-secret"}]}""", language);
        Assert.Equal("1", apps[0].Value);
        Assert.DoesNotContain(apps, f => f.Value.Contains("private", StringComparison.Ordinal));
        var score = NativeReportFacts.Read("M365-010", """{"currentScore":70,"maxScore":100}""", language);
        Assert.Equal(new[] { "70", "100" }, score.Select(f => f.Value));
        Assert.Equal(ReportTexts.Get("unknownValue", language), Assert.Single(NativeReportFacts.Read("M365-009", null, language)).Value);
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Local_application_gaps_are_counted_without_identity_and_exclude_external_apps(string language)
    {
        const string evidence = """{"complete":false,"applications":[{"managedLocally":true,"ownerCount":0,"credentialsComplete":false,"credentials":[{"id":"private-secret","expiresAt":null}]},{"managedLocally":true,"ownerCount":null,"credentialsComplete":true,"credentials":[]},{"managedLocally":false,"ownerCount":0,"credentialsComplete":false,"credentials":[]}]}""";
        var facts = NativeReportFacts.Read("M365-012", evidence, language);
        string Value(string key) => Assert.Single(facts, f => f.Label == ReportTexts.Get(key, language)).Value;
        Assert.Equal("2", Value("fact.localApps"));
        Assert.Equal("1", Value("fact.localAppsNoOwner"));
        Assert.Equal("1", Value("fact.localAppsUnknownOwner"));
        Assert.Equal("1", Value("fact.localAppsIncompleteCredentials"));
        Assert.Equal("1", Value("fact.credentialsUnknownExpiry"));
        Assert.DoesNotContain(facts, f => f.Value.Contains("private", StringComparison.Ordinal));
        var missing = NativeReportFacts.Read("M365-012", "{}", language);
        Assert.Equal(ReportTexts.Get("unknownValue", language), Assert.Single(missing, f => f.Label == ReportTexts.Get("fact.localApps", language)).Value);
    }
    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Permission_pairs_are_aggregated_without_names_and_missing_lists_are_unknown(string language)
    {
        const string evidence = """{"complete":false,"applications":[{"permissionsComplete":true,"applicationPermissions":["private-permission"],"delegatedPermissions":["private-scope"]},{"permissionsComplete":false,"applicationPermissions":["another"],"delegatedPermissions":[]}]}""";
        var facts = NativeReportFacts.Read("M365-011", evidence, language);
        string Value(string key) => Assert.Single(facts, f => f.Label == ReportTexts.Get(key, language)).Value;
        Assert.Equal("1", Value("fact.appsIncompletePermissions"));
        Assert.Equal("2", Value("fact.observedAppPermissions"));
        Assert.Equal("1", Value("fact.observedDelegatedPermissions"));
        Assert.DoesNotContain(facts, f => f.Value.Contains("private", StringComparison.Ordinal));
        var missing = NativeReportFacts.Read("M365-011", """{"complete":true,"applications":[{}]}""", language);
        Assert.Equal(ReportTexts.Get("unknownValue", language), Assert.Single(missing, f => f.Label == ReportTexts.Get("fact.observedAppPermissions", language)).Value);
        Assert.Equal("1", Assert.Single(missing, f => f.Label == ReportTexts.Get("fact.appsIncompletePermissions", language)).Value);
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Device_aggregates_distinguish_unknown_from_negative_and_hide_identities(string language)
    {
        const string intune = """{"complete":false,"devices":[{"id":"private-device","complianceState":"compliant","encrypted":true},{"complianceState":"noncompliant","encrypted":false},{"complianceState":"unknown","encrypted":null}]}""";
        var facts = NativeReportFacts.Read("M365-008", intune, language);
        string Value(string key) => Assert.Single(facts, f => f.Label == ReportTexts.Get(key, language)).Value;
        foreach (var key in new[] { "fact.intuneCompliant", "fact.intuneNoncompliant", "fact.intuneOtherUnknown", "fact.intuneUnencrypted", "fact.intuneUnknownEncryption" }) Assert.Equal("1", Value(key));
        Assert.DoesNotContain(facts, f => f.Value.Contains("private", StringComparison.Ordinal));
        const string defender = """{"complete":true,"devices":[{"risk":"high","health":"inactive","onboarded":false},{"risk":"unknown","health":"unknown","onboarded":null},{"risk":"medium","health":"active","onboarded":true}]}""";
        var mde = NativeReportFacts.Read("M365-009", defender, language);
        foreach (var key in new[] { "fact.defenderHighRisk", "fact.defenderUnknownRisk", "fact.defenderInactiveImpaired", "fact.defenderUnknownHealth", "fact.defenderMediumRisk", "fact.defenderNotOnboarded", "fact.defenderUnknownOnboarding" })
            Assert.Equal("1", Assert.Single(mde, f => f.Label == ReportTexts.Get(key, language)).Value);
    }

}
