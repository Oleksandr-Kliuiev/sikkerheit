using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class PilotExpansionRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static JsonNode Policy() => JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
    private static RuleOutcome Run(string id, JsonNode evidence, Action<JsonNode>? edit = null, bool informational = false)
    {
        var policy = Policy(); policy["checks"]![id]!["assessmentMode"] = informational ? "informational" : "assessed";
        edit?.Invoke(policy);
        var config = JsonSerializer.SerializeToElement(policy);
        var input = new RuleInput(id, "test", "collected", JsonSerializer.SerializeToElement(evidence), null, DateTimeOffset.UtcNow);
        return id.StartsWith("WIN-", StringComparison.Ordinal) ? WindowsRules.Evaluate(input, id, config, new(false, new Dictionary<string, RuleInput>(), null))
            : id.StartsWith("MAC-", StringComparison.Ordinal) ? MacRules.Evaluate(input, id, config, false) : RuleEngine.Evaluate(input, id, config);
    }

    private static JsonNode Firewall() => JsonNode.Parse("""{"scope":"active_store","rulesInspected":5,"broadManagementAllowCount":0,"unresolvedRuleCount":0,"complete":true}""")!;
    private static JsonNode Lock() => JsonNode.Parse("""{"scope":"console_user","passwordRequired":true,"passwordDelaySeconds":0,"maxDisplayIdleSeconds":600,"screenSaverIdleSeconds":null,"powerProfilesComplete":true}""")!;

    [Theory, Invariant("INV-240")]
    [InlineData(false, 0)] [InlineData(true, 1)]
    public void Incomplete_firewall_does_not_pass(bool complete, int unresolved)
    {
        var e = Firewall(); e["complete"] = complete; e["unresolvedRuleCount"] = unresolved;
        var result = Run("WIN-024", e); Assert.Equal("unknown", result.Result); Assert.Equal("partial_data", result.ReasonCode);
    }

    [Fact]
    public void Firewall_observed_candidate_survives_incomplete_inventory_but_not_informational_mode()
    {
        var e = Firewall(); Assert.Equal("pass", Run("WIN-024", e).Result);
        e["complete"] = false; e["broadManagementAllowCount"] = 1;
        Assert.Equal("fail", Run("WIN-024", e).Result);
        Assert.Null(Run("WIN-024", e, informational: true).Result);
        e["broadManagementAllowCount"] = 6; Assert.Equal("unknown", Run("WIN-024", e).Result);
    }

    [Fact, Invariant("INV-241")]
    public void Unknown_password_requirement_is_unknown()
    {
        var e = Lock(); e["passwordRequired"] = null;
        Assert.Equal("unmapped_state", Run("MAC-009", e).ReasonCode);
    }

    [Fact]
    public void Lock_uses_all_power_profiles_delay_and_known_alternative_trigger()
    {
        var e = Lock(); Assert.Equal("pass", Run("MAC-009", e).Result);
        e["passwordDelaySeconds"] = 61; Assert.Equal("fail", Run("MAC-009", e).Result);
        e["passwordDelaySeconds"] = 0; e["maxDisplayIdleSeconds"] = 1200;
        Assert.Equal("unknown", Run("MAC-009", e).Result); // Unknown screen saver could still lock earlier.
        e["screenSaverIdleSeconds"] = 0; Assert.Equal("fail", Run("MAC-009", e).Result);
        e["screenSaverIdleSeconds"] = 300; Assert.Equal("pass", Run("MAC-009", e).Result);
        e["powerProfilesComplete"] = false; e["screenSaverIdleSeconds"] = null;
        Assert.Equal("unknown", Run("MAC-009", e).Result);
        e["passwordRequired"] = false; Assert.Equal("fail", Run("MAC-009", e).Result);
    }

    [Fact]
    public void Existing_revisions_remain_valid_and_receipts_cannot_be_assessed()
    {
        var policy = Policy();
        foreach (var id in new[] { "WIN-024", "MAC-009", "MAC-010" })
        {
            policy["checks"]!.AsObject().Remove(id);
            var active = policy["activeCheckIds"]!.AsArray(); var index = active.Select(n => n!.GetValue<string>()).ToList().IndexOf(id);
            if (index >= 0) active.RemoveAt(index);
        }
        policy["checks"]!["M365-002"]!["parameters"]!.AsObject().Remove("phishingResistantRegistrationRequired");
        Assert.Empty(Schemas.ValidateComponent("PolicyConfiguration", JsonSerializer.SerializeToElement(policy)));
        PolicyRules.Validate(JsonSerializer.SerializeToElement(policy));
        policy = Policy(); policy["checks"]!["MAC-010"]!["assessmentMode"] = "assessed";
        Assert.NotEmpty(Schemas.ValidateComponent("PolicyConfiguration", JsonSerializer.SerializeToElement(policy)));
    }
}
