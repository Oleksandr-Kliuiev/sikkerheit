using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class MacRuleInvariantTests
{
    private static JsonElement Policy => JsonDocument.Parse(TestPolicy.AllChecks).RootElement;

    [Fact]
    [Invariant("INV-209")]
    public void Permission_denied_is_unknown_for_every_assessed_Mac_check()
    {
        foreach (var id in Enumerable.Range(1, 5).Select(i => $"MAC-{i:000}"))
        {
            var input = new RuleInput(id, "device", "unavailable", null, "permission_denied", DateTimeOffset.UtcNow);
            var result = MacRules.Evaluate(input, id, Policy, false);
            Assert.Equal("unknown", result.Result);
            Assert.Equal("permission_denied", result.ReasonCode);
        }
    }

    [Theory]
    [InlineData(true, "pass")]
    [InlineData(false, "fail")]
    public void Explicit_protection_state_is_evaluated(bool enabled, string expected)
    {
        var input = new RuleInput("MAC-002", "device", "collected", JsonSerializer.SerializeToElement(new { enabled }), null, DateTimeOffset.UtcNow);
        Assert.Equal(expected, MacRules.Evaluate(input, "MAC-002", Policy, false).Result);
        Assert.Equal("unknown", MacRules.Evaluate(input, "MAC-002", Policy, true).Result);
    }

    [Theory]
    [InlineData(1L, "fail", "critical")]
    [InlineData(3_000_000_000L, "fail", "warning")]
    [InlineData(20_000_000_000L, "pass", null)]
    public void Disk_uses_byte_thresholds(long freeBytes, string expected, string? severity)
    {
        var input = new RuleInput("MAC-001", "device", "collected", JsonSerializer.SerializeToElement(new { totalBytes = 100_000_000_000L, freeBytes }), null, DateTimeOffset.UtcNow);
        var result = MacRules.Evaluate(input, "MAC-001", Policy, false);
        Assert.Equal(expected, result.Result);
        Assert.Equal(severity, result.Severity);
    }

    [Fact]
    public void Old_policy_remains_valid_and_Mac_template_adds_optional_fields()
    {
        var old = JsonNode.Parse(Policy.GetRawText())!.AsObject();
        foreach (var id in AgentPlatforms.Checks("macos"))
        {
            old["checks"]!.AsObject().Remove(id);
            var active = old["activeCheckIds"]!.AsArray();
            active.Remove(active.Single(x => x!.GetValue<string>() == id));
        }
        var schemas = new ContractSchemas();
        var legacy = JsonSerializer.SerializeToElement(old);
        Assert.Empty(schemas.ValidateComponent("PolicyConfiguration", legacy));
        PolicyRules.Validate(legacy);
        var checks = new JsonObject();
        foreach (var id in AgentPlatforms.Checks("macos"))
            checks[id] = JsonNode.Parse(Policy.GetProperty("checks").GetProperty(id).GetRawText());
        var content = JsonSerializer.SerializeToElement(new { scope = "macos", activeCheckIds = checks.Select(x => x.Key).ToArray(), checks });
        var merged = PolicyTemplateContent.Merge(schemas, legacy, content, "Test");
        Assert.True(merged.GetProperty("checks").TryGetProperty("MAC-008", out _));
        Assert.Equal(AgentPlatforms.Checks("macos").Count(), merged.GetProperty("activeCheckIds").EnumerateArray().Count(x => x.GetString()!.StartsWith("MAC-", StringComparison.Ordinal)));
    }
}
