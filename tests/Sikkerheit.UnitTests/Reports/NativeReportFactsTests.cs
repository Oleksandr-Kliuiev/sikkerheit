using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class NativeReportFactsTests
{
    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Every_native_check_has_a_neutral_localized_title_and_missing_facts_are_explicit(string language)
    {
        foreach (var id in AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).Concat(AgentPlatforms.Checks("linux")))
        {
            Assert.True(ReportTexts.Has("information." + id), id);
            Assert.NotEqual(id, ReportTexts.Get("information." + id, language));
            var fact = Assert.Single(NativeReportFacts.Read(id, null, language));
            Assert.Equal(ReportTexts.Get("unknownValue", language), fact.Value);
        }
        Assert.Empty(NativeReportFacts.Read("M365-001", "{}", language));
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Linux_keeps_unknown_false_and_scope_distinct_without_copying_user_names(string language)
    {
        var facts = NativeReportFacts.Read("LIN-003", """{"ufwEnabled":false,"firewalldRunning":null,"coverage":"managed_services_only","users":["private-account"]}""", language);
        Assert.Equal(ReportTexts.Get("no",language),facts[0].Value);
        Assert.Equal(ReportTexts.Get("unknownValue",language),facts[1].Value);
        Assert.NotEqual("managed_services_only",facts[2].Value);
        Assert.DoesNotContain(facts,f=>f.Value.Contains("private-account",StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Unknown_false_and_true_remain_distinct(string language)
    {
        var facts = NativeReportFacts.Read("MAC-006", """
            {"automaticCheckEnabled":null,"automaticDownloadEnabled":false,"criticalUpdateInstallEnabled":true}
            """, language);
        Assert.Equal(new[] { "unknownValue", "no", "yes" }.Select(key => ReportTexts.Get(key, language)), facts.Select(f => f.Value));
        var accounts = NativeReportFacts.Read("WIN-020", """
            {"complete":false,"accounts":[{"sid":"private-sid","disabled":null,"passwordRequired":null}]}
            """, language);
        Assert.Equal(ReportTexts.Get("unknownValue", language), accounts.Single(f => f.Label == ReportTexts.Get("fact.activeAccounts", language)).Value);
        Assert.DoesNotContain(accounts, f => f.Value.Contains("private-sid", StringComparison.Ordinal));
        Assert.Equal(ReportTexts.Get("unknownValue", language), NativeReportFacts.Read("WIN-020", "{}", language)
            .Single(f => f.Label == ReportTexts.Get("fact.noPassword", language)).Value);
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Empty_legacy_service_list_is_unknown_not_a_blank_or_absence(string language)
    {
        var facts = NativeReportFacts.Read("WIN-023", """{"smb1ClientEnabled":null,"services":[]}""", language);
        Assert.Equal(ReportTexts.Get("unknownValue", language), facts.Single(f => f.Label == ReportTexts.Get("fact.services", language)).Value);
    }

    [Fact]
    public void Software_sample_is_bounded_and_retains_completeness_and_scope()
    {
        var products = Enumerable.Range(0, 15).Select(i => new { name = "Product " + i, version = "2.0", publisher = "Never copied" });
        var facts = NativeReportFacts.Read("WIN-015", System.Text.Json.JsonSerializer.Serialize(new { products, complete = false }), "en");
        Assert.Equal("15", facts.Single(f => f.Label == "Software count").Value);
        Assert.Equal("No", facts.Single(f => f.Label == "Complete collection").Value);
        var sample = facts.Single(f => f.Label == "Software (up to 10)").Value;
        Assert.Contains("Product 9", sample, StringComparison.Ordinal); Assert.DoesNotContain("Product 10", sample, StringComparison.Ordinal);
        Assert.DoesNotContain(facts, f => f.Value.Contains("Never copied", StringComparison.Ordinal));
    }

    [Fact]
    public void Dates_use_saved_UTC_and_policy_values_are_not_reinterpreted()
    {
        var date = Assert.Single(NativeReportFacts.Read("WIN-004", """{"signatureLastUpdatedAt":"2026-10-23T13:45:00+02:00"}""", "en"));
        Assert.Equal("2026-10-23 11:45", date.Value);
        var facts = NativeReportFacts.Read("WIN-018", """{"inactivitySeconds":0,"uacEnabled":false,"minimumPasswordLength":0,"lockoutThreshold":0}""", "en");
        Assert.Equal(new[] { "0", "No", "0", "0" }, facts.Select(f => f.Value));
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void Closed_native_states_do_not_accidentally_become_unknown(string language)
    {
        var unknown = ReportTexts.Get("unknownValue", language);
        foreach (var state in new[] { "fully_encrypted", "fully_decrypted", "encrypting", "decrypting", "encryption_paused", "decryption_paused" })
        {
            var facts=NativeReportFacts.Read("WIN-002",System.Text.Json.JsonSerializer.Serialize(new { volumeStatus=state,protectionStatus="on",encryptionPercentage=50 }),language);
            Assert.DoesNotContain(facts,f=>f.Value==unknown);
        }
        foreach(var join in new[]{"entra_joined","hybrid_joined","domain_joined","not_joined"})
            Assert.NotEqual(unknown,Assert.Single(NativeReportFacts.Read("WIN-010",System.Text.Json.JsonSerializer.Serialize(new { joinType=join }),language)).Value);
    }
}
