using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class DomainRulesTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-29T12:00:00Z");
    private static readonly ContractSchemas Schemas = new();
    private static JsonObject Configuration()
    {
        var configuration = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!.AsObject();
        foreach (var id in DomainAssessment.SourceChecks.Keys) configuration["checks"]![id]!["assessmentMode"] = "assessed";
        return configuration;
    }
    private static JsonObject Evidence(string id) => new()
    {
        ["assetId"] = Guid.NewGuid(), ["assetRevision"] = 1, ["runId"] = Guid.NewGuid(), ["scopeId"] = Guid.NewGuid(),
        ["scopeRevision"] = 1, ["profileId"] = Guid.NewGuid(), ["profileRevision"] = 1,
        ["toolVersion"] = "6.0.4", ["toolSha256"] = new string('a', 64), ["rulesRevision"] = "sha256:" + new string('b', 64),
        ["sourceBinding"] = new string('c', 64), ["sourceKind"] = "managed_runner", ["runCreatedAt"] = UtcTimeConverter.Format(Now.AddMinutes(-1)),
        ["observedAt"] = UtcTimeConverter.Format(Now), ["receivedAt"] = UtcTimeConverter.Format(Now),
        ["runState"] = "partial", ["checkStatus"] = "observed", ["checkReason"] = null, ["dkimStatus"] = "not_checked",
        ["facts"] = JsonNode.Parse(id switch
        {
            "DNS-001" => """{"recordPresent":true,"valid":true,"allAction":"fail","lookupCount":1,"authorization":{"complete":true,"ipv4PassPrefixMinimum":24,"ipv6PassPrefixMinimum":64}}""",
            "DNS-002" => """{"recordPresent":true,"valid":true,"policy":"reject","subdomainPolicy":"reject","legacyPercentage":{"valid":true,"value":100}}""",
            "DNS-003" => """{"policyPresent":true,"valid":true,"mode":"enforce"}""",
            "DNS-004" => """{"recordPresent":true,"valid":true}""",
            _ => """{"validated":true}""",
        }),
    };
    private static RuleOutcome Evaluate(string id, JsonObject evidence, DateTimeOffset? observed = null,
        JsonObject? config = null, string? required = null) => RuleEngine.Evaluate(new(id, "asset-id", "collected",
            JsonSerializer.SerializeToElement(evidence), null, observed ?? Now) { EvaluatedAt = Now, RequiredSourceBinding = required },
            id, JsonSerializer.SerializeToElement(config ?? Configuration()));

    [Theory]
    [InlineData("DNS-001")][InlineData("DNS-002")][InlineData("DNS-003")][InlineData("DNS-004")][InlineData("DNS-005")]
    public void Qualified_per_check_facts_can_pass_inside_a_partial_run_without_claiming_dkim(string id)
    {
        var evidence = Evidence(id);
        Assert.Empty(Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", JsonSerializer.SerializeToElement(evidence)));
        Assert.Equal("pass", Evaluate(id, evidence).Result);
        foreach (var language in Texts.Languages) { Assert.NotEqual(id, Texts.Title(id, language)); Assert.NotEmpty(Texts.Recommendation(id, language)); }
    }

    [Theory]
    [InlineData("spf-broad", "fail")][InlineData("spf-dynamic", "unknown")][InlineData("spf-legacy", "unknown")]
    [InlineData("spf-incomplete-broad", "fail")][InlineData("spf-invalid", "fail")][InlineData("spf-softfail", "fail")]
    [InlineData("spf-lookups", "fail")][InlineData("spf-neutral", "fail")][InlineData("spf-null", "unknown")]
    [InlineData("pct-low", "fail")][InlineData("pct-invalid", "fail")][InlineData("pct-legacy", "unknown")]
    [InlineData("dmarc-none", "fail")][InlineData("dmarc-null", "unknown")]
    public void Incomplete_or_permissive_facts_cannot_become_false_pass(string scenario, string expected)
    {
        var id = scenario.StartsWith("spf", StringComparison.Ordinal) ? "DNS-001" : "DNS-002";
        var e = Evidence(id); var facts = e["facts"]!;
        switch (scenario)
        {
            case "spf-broad": facts["authorization"]!["ipv4PassPrefixMinimum"] = 0; break;
            case "spf-incomplete-broad": facts["authorization"]!["ipv6PassPrefixMinimum"] = 0; facts["authorization"]!["complete"] = false; break;
            case "spf-dynamic": facts["authorization"]!["complete"] = false; break;
            case "spf-legacy": facts.AsObject().Remove("authorization"); break;
            case "spf-invalid": facts["valid"] = false; break;
            case "spf-softfail": facts["allAction"] = "softfail"; break;
            case "spf-lookups": facts["lookupCount"] = 11; break;
            case "spf-neutral": facts["allAction"] = "neutral"; break;
            case "spf-null": facts["recordPresent"] = null; break;
            case "pct-low": facts["legacyPercentage"]!["value"] = 25; break;
            case "pct-invalid": facts["legacyPercentage"]!["valid"] = false; facts["legacyPercentage"]!["value"] = null; break;
            case "pct-legacy": facts.AsObject().Remove("legacyPercentage"); break;
            case "dmarc-none": facts["policy"] = "none"; break;
            case "dmarc-null": facts["valid"] = null; break;
        }
        Assert.Equal(expected, Evaluate(id, e).Result);
    }

    [Theory]
    [InlineData("operator")][InlineData("future")][InlineData("stale")][InlineData("failed")]
    [InlineData("cancelled")][InlineData("unsupported")][InlineData("scope")]
    public void Unverified_stale_or_unexecuted_input_never_passes(string fault)
    {
        var e = Evidence("DNS-001"); var observed = Now;
        if (fault == "operator") e["sourceKind"] = "operator_provided";
        if (fault == "future") observed = Now.AddSeconds(1);
        if (fault == "stale") observed = Now.AddHours(-72);
        if (fault is "failed" or "cancelled") e["runState"] = fault;
        if (fault == "unsupported") { e["checkStatus"] = "unsupported"; e["facts"] = null; }
        Assert.Equal("unknown", Evaluate("DNS-001", e, observed, required: fault == "scope" ? new string('d', 64) : null).Result);
    }

    [Fact]
    public void Customer_parameters_and_informational_mode_are_applied()
    {
        var config = Configuration(); var e = Evidence("DNS-001"); e["facts"]!["allAction"] = "softfail";
        config["checks"]!["DNS-001"]!["parameters"]!["requireHardFail"] = false;
        Assert.Equal("pass", Evaluate("DNS-001", e, config: config).Result);
        config["checks"]!["DNS-001"]!["assessmentMode"] = "informational";
        Assert.Null(Evaluate("DNS-001", e, config: config).Result);
    }

    [Fact]
    public void Domain_subjects_do_not_acquire_windows_server_checks_or_require_a_tenant()
    {
        var subject = new Subject { Type = "domain", Key = Guid.NewGuid().ToString() };
        var facts = new SavedFacts([subject], [], new Dictionary<(Guid, string), Observation>());
        Assert.Equal(DomainAssessment.SourceChecks.Keys.Order(), Catalog.Checks.Where(c => facts.Applies(subject, c)).Select(c => c.CheckId).Order());
    }
}
