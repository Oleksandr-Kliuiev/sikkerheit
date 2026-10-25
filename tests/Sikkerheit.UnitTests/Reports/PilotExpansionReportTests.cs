using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class PilotExpansionReportTests
{
    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void New_facts_are_bounded_localized_and_unknown_is_visible(string language)
    {
        var firewall = NativeReportFacts.Read("WIN-024", """{"rulesInspected":100,"broadManagementAllowCount":2,"unresolvedRuleCount":1,"complete":false}""", language);
        Assert.Equal(4, firewall.Count);
        Assert.All(firewall, fact => Assert.DoesNotContain("fact.", fact.Label));
        var update = NativeReportFacts.Read("MAC-010", """{"configurationVersion":null,"configurationInstalledAt":null,"payloadVersion":null,"payloadInstalledAt":null,"automaticSecurityUpdatesEnabled":null}""", language);
        Assert.Equal(5, update.Count); Assert.All(update, fact => Assert.False(string.IsNullOrEmpty(fact.Value)));
        foreach (var id in new[] { "WIN-024", "MAC-009", "MAC-010" })
        {
            Assert.NotEqual(id, Texts.Title(id, language)); Assert.NotEmpty(Texts.Recommendation(id, language));
        }
        var explanation = Texts.Explanation("""{"explanation":"m365-003.unknown.scope_review","arguments":{"excludedRoles":"1","emptyGroups":"2","unresolvedGroups":"0"}}""", language);
        Assert.DoesNotContain("{", explanation); Assert.DoesNotContain("m365-003.", explanation);
    }
}
