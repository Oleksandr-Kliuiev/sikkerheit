using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class ServiceRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static readonly DateTimeOffset Now = new(2026, 10, 30, 10, 0, 0, TimeSpan.Zero);
    private static JsonObject Policy()
    {
        var result = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!.AsObject();
        foreach (var id in ServiceControls.Sources.Keys) result["checks"]![id]!["assessmentMode"] = "assessed";
        return result;
    }
    private static JsonObject Facts(string id) => JsonNode.Parse(id switch
    {
        "TLS-001" => """{"trusted":true}""", "TLS-002" => """{"matches":true}""",
        "TLS-003" => """{"notAfter":"2026-12-01T12:34:56Z"}""",
        "TLS-004" => """{"tls10":false,"tls11":false,"tls12":true,"tls13":null}""",
        "TLS-005" => """{"weakCipherCount":0}""",
        "SSH-001" => """{"weakAlgorithmCount":0,"hostKeyMinimumBits":null}""",
        _ => """{"matched":true,"evidenceKind":"content"}""",
    })!.AsObject();
    private static JsonObject Evidence(string id) => new()
    {
        ["assetId"] = Guid.NewGuid(), ["assetRevision"] = 1, ["runId"] = Guid.NewGuid(), ["scopeId"] = Guid.NewGuid(),
        ["scopeRevision"] = 1, ["profileId"] = Guid.NewGuid(), ["profileRevision"] = 1,
        ["toolVersion"] = "synthetic-1", ["toolSha256"] = new string('a', 64), ["rulesRevision"] = "sha256:" + new string('b', 64),
        ["sourceBinding"] = new string('c', 64), ["sourceKind"] = "managed_runner",
        ["runCreatedAt"] = UtcTimeConverter.Format(Now.AddMinutes(-1)), ["observedAt"] = UtcTimeConverter.Format(Now),
        ["receivedAt"] = UtcTimeConverter.Format(Now), ["runState"] = "partial", ["checkStatus"] = "observed", ["checkReason"] = null,
        ["limitations"] = new JsonArray(), ["facts"] = Facts(id),
    };
    private static RuleOutcome Evaluate(string id, JsonObject? evidence = null, string? binding = null, DateTimeOffset? observed = null,
        JsonObject? policy = null) => RuleEngine.Evaluate(new(id, Guid.NewGuid().ToString(), "collected",
            JsonSerializer.SerializeToElement(evidence ?? Evidence(id)), null, observed ?? Now)
            { EvaluatedAt = Now, RequiredSourceBinding = binding }, id, JsonSerializer.SerializeToElement(policy ?? Policy()));

    [Theory]
    [InlineData("TLS-001")][InlineData("TLS-002")][InlineData("TLS-003")][InlineData("TLS-004")][InlineData("TLS-005")][InlineData("SSH-001")]
    public void Qualified_independent_facts_can_pass_without_inventing_missing_other_capabilities(string id)
    {
        Assert.Equal("pass", Evaluate(id).Result);
        var e = Evidence(id);
        if (id == "TLS-005") e["limitations"] = new JsonArray("gost_engine_unsupported", "client_simulation_not_run");
        Assert.Equal("pass", Evaluate(id, e).Result);
    }

    [Fact, Invariant("INV-299")]
    public void Web_passes_only_on_an_answer_without_match_and_no_answer_false_or_version_only_stay_unknown()
    {
        foreach (var id in new[] { "WEB-001", "WEB-002", "WEB-003" })
        {
            Assert.Equal("fail", Evaluate(id).Result);
            foreach (var pair in new (bool? Matched, string? Kind)[] { (false, "content"), (false, null), (null, null),
                (true, "version"), (true, "response"), (null, "response") })
            {
                var e = Evidence(id); e["facts"]!["matched"] = pair.Matched; e["facts"]!["evidenceKind"] = pair.Kind;
                Assert.Equal("unknown", Evaluate(id, e).Result); Assert.Equal("partial_data", Evaluate(id, e).ReasonCode);
            }
            var missing = Evidence(id); missing["checkStatus"] = "unsupported"; missing["checkReason"] = "unsupported"; missing["facts"] = null;
            Assert.Equal("unknown", Evaluate(id, missing).Result);
            var answered = Evidence(id); answered["facts"] = new JsonObject { ["matched"] = false, ["evidenceKind"] = "response" };
            Assert.Equal("pass", Evaluate(id, answered).Result);
            Assert.Empty(Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", JsonSerializer.SerializeToElement(answered)));
            var operatorFacts = Evidence(id); operatorFacts["facts"] = new JsonObject { ["matched"] = false, ["evidenceKind"] = "response" };
            operatorFacts["sourceKind"] = "operator_provided";
            Assert.Equal("unknown", Evaluate(id, operatorFacts).Result);
            Assert.Equal("unknown", Evaluate(id, answered, binding: new string('d', 64)).Result);
            Assert.Equal("pass", Evaluate(id, answered, binding: new string('c', 64)).Result);
        }
    }

    [Fact, Invariant("INV-300")]
    public void An_operator_or_different_binding_cannot_close_the_last_confirmed_service_failure()
    {
        var e = Evidence("TLS-001"); e["sourceKind"] = "operator_provided";
        Assert.Equal("unknown", Evaluate("TLS-001", e).Result);
        foreach (var attempt in Enumerable.Range(0, 2))
            Assert.Equal("unknown", Evaluate("TLS-001", binding: new string('d', 64)).Result);
        Assert.Equal("pass", Evaluate("TLS-001", binding: new string('c', 64)).Result);
        Assert.Equal("unknown", Evaluate("TLS-001", observed: Now.AddHours(-72)).Result);
        Assert.Equal("unknown", Evaluate("TLS-001", observed: Now.AddSeconds(1)).Result);
    }

    [Theory]
    [InlineData("TLS-001", "trusted")][InlineData("TLS-002", "matches")][InlineData("TLS-003", "notAfter")]
    [InlineData("TLS-004", "tls10")][InlineData("TLS-005", "weakCipherCount")][InlineData("SSH-001", "weakAlgorithmCount")]
    public void Unknown_required_facts_never_turn_into_success(string id, string field)
    {
        var e = Evidence(id); e["facts"]![field] = null;
        Assert.Equal("unknown", Evaluate(id, e).Result);
    }

    [Theory]
    [InlineData("TLS-001", "trusted", false)][InlineData("TLS-002", "matches", false)]
    [InlineData("TLS-004", "tls10", true)][InlineData("TLS-004", "tls11", true)]
    public void Measured_configuration_failures_are_not_hidden_by_partial_run(string id, string field, bool value)
    { var e = Evidence(id); e["facts"]![field] = value; Assert.Equal("fail", Evaluate(id, e).Result); }

    [Fact]
    public void Expiry_boundary_uses_exact_seconds_and_the_policy_threshold()
    {
        var e = Evidence("TLS-003");
        e["facts"]!["notAfter"] = UtcTimeConverter.Format(Now.AddDays(14)); Assert.Equal("fail", Evaluate("TLS-003", e).Result);
        e["facts"]!["notAfter"] = UtcTimeConverter.Format(Now.AddDays(14).AddSeconds(1)); Assert.Equal("pass", Evaluate("TLS-003", e).Result);
        e["facts"]!["notAfter"] = UtcTimeConverter.Format(Now.AddSeconds(-1)); Assert.Equal("fail", Evaluate("TLS-003", e).Result);
    }

    [Fact]
    public void Every_evidence_and_source_fact_shape_matches_the_closed_contract_and_has_all_translations()
    {
        foreach (var id in ServiceControls.Sources.Keys)
        {
            var e = Evidence(id);
            Assert.Empty(Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", JsonSerializer.SerializeToElement(e)));
            e["response"] = "MUST_NOT_ACCEPT_RAW";
            Assert.NotEmpty(Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", JsonSerializer.SerializeToElement(e)));
            foreach (var lang in Texts.Languages) Assert.True(Texts.HasCheckTexts(id, lang));
        }
    }

    [Fact]
    public void Optional_service_defaults_are_informational_and_do_not_implicitly_enable_scans()
    {
        var policy = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
        foreach (var id in ServiceControls.Sources.Keys)
        {
            Assert.Equal("informational", policy["checks"]![id]!["assessmentMode"]!.GetValue<string>());
            Assert.DoesNotContain(policy["activeCheckIds"]!.AsArray(), value => value!.GetValue<string>() == id);
            var evidence = Evidence(id);
            Assert.Null(Evaluate(id, evidence, policy: policy.AsObject()).Result);
        }
    }
}
