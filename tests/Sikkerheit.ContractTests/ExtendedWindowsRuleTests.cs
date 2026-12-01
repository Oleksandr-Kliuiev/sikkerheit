using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class ExtendedWindowsRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static readonly string Defaults = TestPolicy.AllChecks;

    private static RuleOutcome Run(string id, string? evidence, string? unavailable = null, bool clock = false,
        bool informational = false)
    {
        var policy = JsonNode.Parse(Defaults)!;
        policy["checks"]![id]!["assessmentMode"] = informational ? "informational" : "assessed";
        var input = evidence is null && unavailable is null ? null : new RuleInput(id, "device",
            unavailable is null ? "collected" : "unavailable",
            evidence is null ? null : JsonDocument.Parse(evidence).RootElement, unavailable, DateTimeOffset.UtcNow);
        return WindowsRules.Evaluate(input, id, JsonSerializer.SerializeToElement(policy), new WindowsContext(clock,
            new Dictionary<string, RuleInput>(), null));
    }

    [Theory]
    [InlineData("2.0", true, true, "pass")]
    [InlineData("1.2", true, true, "fail")]
    [InlineData("2.0", false, true, "fail")]
    [InlineData("2.0", true, false, "fail")]
    [InlineData("unknown", true, true, "unknown")]
    [InlineData("2.0", null, true, "unknown")]
    [InlineData(null, true, true, "unknown")]
    [Invariant("INV-211")]
    public void Tpm_needs_positive_known_state(string? version, bool? enabled, bool? activated, string expected)
    {
        var evidence = JsonSerializer.Serialize(new { present = true, enabled, activated, specVersion = version });
        Assert.Equal(expected, Run("WIN-012", evidence).Result);
    }

    [Fact]
    public void Tpm_absence_reported_by_existing_provider_is_a_failure() =>
        Assert.Equal("fail", Run("WIN-012", """{"present":false,"enabled":null,"activated":null,"specVersion":null}""").Result);

    [Theory]
    [InlineData(false, null, "pass")]
    [InlineData(true, true, "pass")]
    [InlineData(true, false, "fail")]
    [InlineData(true, null, "unknown")]
    [Invariant("INV-212")]
    public void Rdp_needs_nla_when_enabled(bool enabled, bool? nla, string expected)
    {
        var outcome = Run("WIN-013", JsonSerializer.Serialize(new { rdpEnabled = enabled, nlaRequired = nla }));
        Assert.Equal(expected, outcome.Result);
        if (expected == "unknown") Assert.Equal("unmapped_state", outcome.ReasonCode);
        if (expected == "fail") Assert.Equal("critical", outcome.Severity);
    }

    [Theory]
    [InlineData(true, "fail")]
    [InlineData(false, "pass")]
    public void Smb1_server_must_be_disabled(bool enabled, string expected) =>
        Assert.Equal(expected, Run("WIN-014", JsonSerializer.Serialize(new { smb1ServerEnabled = enabled })).Result);

    [Theory]
    [InlineData("unsupported")]
    [InlineData("permission_denied")]
    [InlineData("collector_timeout")]
    [InlineData("temporary_error")]
    [Invariant("INV-213")]
    public void Unavailable_facts_never_pass(string reason)
    {
        foreach (var id in new[] { "WIN-012", "WIN-013", "WIN-014" })
        {
            var outcome = Run(id, null, reason);
            Assert.Equal("unknown", outcome.Result);
            Assert.Equal(reason, outcome.ReasonCode);
            Assert.Null(Run(id, null, reason, informational: true).Result);
            Assert.Equal("missing_observation", Run(id, null).ReasonCode);
            Assert.Equal("clock_inconsistent", Run(id, null, reason, clock: true).ReasonCode);
        }
    }

    [Fact]
    public void Old_policies_and_templates_remain_valid_and_extensions_are_opt_in()
    {
        var old = JsonNode.Parse(Defaults)!;
        var ids = new[] { "WIN-012", "WIN-013", "WIN-014" };
        var active = old["activeCheckIds"]!.AsArray();
        foreach (var id in ids)
        {
            Assert.Equal("informational", old["checks"]![id]!["assessmentMode"]!.GetValue<string>());
            old["checks"]!.AsObject().Remove(id);
            active.Remove(active.Single(n => n!.GetValue<string>() == id));
        }
        var configuration = JsonSerializer.SerializeToElement(old);
        Assert.Empty(Schemas.ValidateComponent("PolicyConfiguration", configuration));
        PolicyRules.Validate(configuration);
        var template = JsonNode.Parse("""{"scope":"windows","activeCheckIds":["WIN-011","WIN-012","WIN-013","WIN-014"],"checks":{}}""")!;
        var properties = Schemas.Api.GetProperty("components").GetProperty("schemas")
            .GetProperty("PolicyTemplateContent").GetProperty("oneOf")[1].GetProperty("properties")
            .GetProperty("checks").GetProperty("properties");
        var defaults = JsonNode.Parse(Defaults)!;
        foreach (var check in properties.EnumerateObject())
        {
            var source = defaults["checks"]![check.Name]!.DeepClone();
            source.AsObject().Remove("notApplicableEditionIds");
            var allowed = check.Value.GetProperty("properties").GetProperty("parameters").GetProperty("properties");
            foreach (var name in source["parameters"]!.AsObject().Select(p => p.Key).ToArray())
                if (!allowed.TryGetProperty(name, out _)) source["parameters"]!.AsObject().Remove(name);
            template["checks"]![check.Name] = source;
        }
        var merged = PolicyTemplateContent.Merge(Schemas, configuration, JsonSerializer.SerializeToElement(template), "Test");
        foreach (var id in ids) Assert.True(merged.GetProperty("checks").TryGetProperty(id, out _));
        foreach (var id in ids) template["checks"]!.AsObject().Remove(id);
        template["activeCheckIds"] = new JsonArray();
        Assert.Empty(Schemas.ValidateComponent("PolicyTemplateContent", JsonSerializer.SerializeToElement(template)));
    }
}
