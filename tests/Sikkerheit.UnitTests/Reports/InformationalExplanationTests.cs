using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Reports;

public sealed class InformationalExplanationTests
{
    [Fact]
    public void Persisted_partial_key_has_a_readable_explanation()
    {
        Assert.Equal("The data was incomplete, so the result cannot be determined.",
            Texts.Explanation("{\"explanation\":\"common.unavailable.partial_data\"}", "en"));
    }

    [Theory]
    [InlineData("nb", "Opplysningene er ufullstendige og vises kun til informasjon; de er ikke vurdert mot policyen.")]
    [InlineData("nn", "Opplysningane er ufullstendige og blir berre viste til informasjon; dei er ikkje vurderte mot policyen.")]
    [InlineData("en", "The source facts are incomplete and shown for information; they are not assessed against the policy.")]
    public void Partial_information_is_localized_without_policy_conclusion(string language, string expected)
    {
        Assert.Equal(expected, Texts.InformationalExplanation("{\"explanation\":\"common.unavailable.partial_data\"}", language));
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Information_only_removes_discarded_outcomes_but_preserves_limits(string language)
    {
        foreach (var key in new[] { "cloud.pass", "cloud.fail", "assurance.pass", "assurance.fail", "mac.pass", "linux.pass" })
        {
            var basis = "{\"explanation\":\"" + key + "\",\"arguments\":{\"count\":\"1\"}}";
            var text = Texts.InformationalExplanation(basis, language);
            Assert.NotEqual(Texts.Explanation(basis, language), text);
            Assert.Equal(Texts.Explanation("{\"explanation\":\"common.informational_source\"}", language), text);
        }
        foreach (var key in new[] { "pilot.lock.disabled", "pilot.lock.delay", "pilot.lock.configured" })
        {
            var basis = "{\"explanation\":\"" + key + "\"}";
            Assert.Equal(Texts.Explanation("{\"explanation\":\"common.informational_screen_lock\"}", language),
                Texts.InformationalExplanation(basis, language));
        }
        foreach (var key in new[] { "common.unavailable.permission_denied", "cloud.unknown", "assurance.unknown" })
        {
            var basis = "{\"explanation\":\"" + key + "\"}";
            Assert.Equal(Texts.Explanation(basis, language), Texts.InformationalExplanation(basis, language));
        }
    }
}
