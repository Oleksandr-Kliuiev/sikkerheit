using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.ContractTests.Invariants;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class LinuxRulesTests
{
    private static JsonElement Policy => JsonDocument.Parse(new PolicyRules(new ContractSchemas()).DefaultConfiguration).RootElement;
    [Theory]
    [Invariant("INV-247")]
    [InlineData("LIN-001")] [InlineData("LIN-002")] [InlineData("LIN-007")] [InlineData("LIN-008")]
    public void Unavailable_assessed_fact_is_unknown(string id)
    {
        var result = LinuxRules.Evaluate(new RuleInput(id, "device", "unavailable", null, "permission_denied", DateTimeOffset.UtcNow), id, Policy, false);
        Assert.Equal("unknown", result.Result); Assert.Equal("permission_denied", result.ReasonCode);
    }
    [Fact]
    public void Informational_firewall_never_has_a_security_verdict()
    {
        var input = new RuleInput("LIN-003", "device", "collected", JsonSerializer.SerializeToElement(new { ufwEnabled = false }), null, DateTimeOffset.UtcNow);
        Assert.Null(LinuxRules.Evaluate(input, "LIN-003", Policy, false).Result);
    }
    [Fact]
    public void Old_policy_omits_optional_Linux_and_template_adds_it_without_changing_Windows()
    {
        var schemas = new ContractSchemas(); var old = JsonNode.Parse(Policy.GetRawText())!;
        foreach (var id in AgentPlatforms.Checks("linux")) old["checks"]!.AsObject().Remove(id);
        var before = old["checks"]!["WIN-001"]!.ToJsonString();
        Assert.Empty(schemas.ValidateComponent("PolicyConfiguration", JsonSerializer.SerializeToElement(old)));
        var checks = new JsonObject();
        foreach (var id in AgentPlatforms.Checks("linux")) checks[id] = JsonNode.Parse(Policy.GetProperty("checks").GetProperty(id).GetRawText());
        var merged = PolicyTemplateContent.Merge(schemas, JsonSerializer.SerializeToElement(old),
            JsonSerializer.SerializeToElement(new { scope = "linux", activeCheckIds = checks.Select(x => x.Key).ToArray(), checks }), "Test");
        Assert.Equal(before, JsonNode.Parse(merged.GetRawText())!["checks"]!["WIN-001"]!.ToJsonString());
        Assert.True(merged.GetProperty("checks").TryGetProperty("LIN-012", out _));
    }
}
