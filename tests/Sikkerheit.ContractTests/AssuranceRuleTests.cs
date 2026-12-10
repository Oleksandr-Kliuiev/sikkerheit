using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class AssuranceRuleTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);
    private const string Mailbox = "11111111-1111-4111-8111-111111111111";
    private static JsonNode Policy() => JsonNode.Parse(TestPolicy.AllChecks)!;
    private static RuleOutcome Run(string id, JsonNode evidence, Action<JsonNode>? parameters = null)
    {
        var policy = Policy(); policy["checks"]![id]!["assessmentMode"] = "assessed";
        parameters?.Invoke(policy["checks"]![id]!["parameters"]!);
        return RuleEngine.Evaluate(new(id, "test", "collected", JsonSerializer.SerializeToElement(evidence), null, Now), id,
            JsonSerializer.SerializeToElement(policy));
    }
    private static JsonNode Backup() => JsonNode.Parse("""
        {"provider":"synthetic","observedAt":"2026-10-20T11:00:00Z","complete":true,"workloads":[
        {"id":"backup-1","lastSuccessAt":"2026-10-20T10:00:00Z","lastAttemptAt":"2026-10-20T10:00:00Z",
         "lastAttemptStatus":"success","retentionDays":30,"immutable":true,
         "lastRestoreTestAt":null,"lastRestoreTestResult":"unknown"}]}
        """)!;
    private static JsonNode Mail() => JsonNode.Parse($$"""
        {"tenantId":"{{Mailbox}}","observedAt":"2026-10-20T11:00:00Z","complete":true,"smtpAuthDisabled":true,
         "mailboxes":[{"id":"{{Mailbox}}","forwardingExternal":false,"externalInboxRules":0,"suspiciousInboxRules":0,"smtpAuthDisabled":null}],"domains":[]}
        """)!;
    private static JsonNode Apps() => JsonNode.Parse($$"""
        {"observedAt":"2026-10-20T11:00:00Z","complete":true,"applications":[{"id":"{{Mailbox}}","appId":"{{Mailbox}}",
         "managedLocally":true,"enabled":true,"ownerCount":1,"applicationPermissions":[],"delegatedPermissions":[],
         "permissionsComplete":true,"credentialsComplete":true,"credentials":[{"id":"{{Mailbox}}","kind":"secret","expiresAt":null}]}]}
        """)!;

    [Fact, Invariant("INV-228")]
    public void Ambiguous_device_binding_is_unknown()
    {
        var source = new JsonObject { ["observedAt"] = "2026-10-20T11:00:00Z", ["complete"] = true };
        var e = new JsonObject { ["atera"] = source.DeepClone(), ["agent"] = source.DeepClone(), ["intune"] = source.DeepClone(),
            ["defender"] = source.DeepClone(), ["ambiguousBindings"] = 1, ["unmatchedAgentCount"] = 0, ["devices"] = new JsonArray() };
        Assert.Equal("unknown", Run("SYS-004", e).Result);
    }

    [Theory]
    [InlineData(0, "not_applicable")]
    [InlineData(2, "unknown")]
    public void A_customer_without_workstations_in_atera_has_nothing_to_cover(int pcsWithAgent, string expected)
    {
        // Owner decision 2026-12-01: an empty, complete and fresh Atera list is «Gjelder ikke» unless PCs with the agent exist.
        var source = new JsonObject { ["observedAt"] = "2026-10-20T11:00:00Z", ["complete"] = true };
        var e = new JsonObject { ["atera"] = source.DeepClone(), ["agent"] = source.DeepClone(), ["intune"] = source.DeepClone(),
            ["defender"] = source.DeepClone(), ["ambiguousBindings"] = 0, ["unmatchedAgentCount"] = pcsWithAgent, ["devices"] = new JsonArray() };
        Assert.Equal(expected, Run("SYS-004", e).Result);
        e["atera"]!["complete"] = false;
        Assert.Equal("unknown", Run("SYS-004", e).Result);
    }
    [Fact, Invariant("INV-229")]
    public void Backup_unknown_retention_does_not_pass()
    {
        var e = Backup(); e["workloads"]![0]!["retentionDays"] = null;
        Assert.Equal("unknown", Run("SYS-005", e, p => p["expectedWorkloadIds"] = new JsonArray("backup-1")).Result);
    }

    [Theory]
    [InlineData("2026-10-19T00:00:00Z", "unknown")]
    [InlineData("2026-10-21T00:00:00Z", "pass")]
    public void A_cached_coverage_exclusion_cannot_outlive_its_approved_period(string expires, string expected)
    {
        var source = new JsonObject { ["observedAt"] = "2026-10-20T11:00:00Z", ["complete"] = true };
        var e = new JsonObject { ["atera"] = source.DeepClone(), ["agent"] = source.DeepClone(), ["intune"] = source.DeepClone(),
            ["defender"] = source.DeepClone(), ["ambiguousBindings"] = 0, ["unmatchedAgentCount"] = 0,
            ["devices"] = new JsonArray(new JsonObject { ["ateraAgentId"] = "123", ["deviceId"] = Mailbox,
                ["entraDeviceId"] = Mailbox, ["agent"] = "present", ["intune"] = "present", ["defender"] = "present" }),
            ["excludedDevices"] = new JsonArray(new JsonObject { ["source"] = "atera", ["id"] = "456", ["reason"] = "Server outside workstation scope", ["expiresAt"] = expires }) };
        Assert.Equal(expected, Run("SYS-004", e).Result);
    }

    [Fact, Invariant("INV-230")]
    public void Successful_backup_does_not_prove_restore()
    {
        Assert.Equal("pass", Run("SYS-005", Backup(), p => p["expectedWorkloadIds"] = new JsonArray("backup-1")).Result);
        Assert.Equal("unknown", Run("SYS-006", Backup(), p => p["expectedWorkloadIds"] = new JsonArray("backup-1")).Result);
    }
    [Fact, Invariant("INV-231")]
    public void Unknown_application_grants_do_not_pass()
    {
        var e = Apps(); e["applications"]![0]!["permissionsComplete"] = false;
        Assert.Equal("unknown", Run("M365-011", e).Result);
        e["applications"]![0]!["permissionsComplete"] = true;
        e["applications"]![0]!["applicationPermissions"] = new JsonArray("00000003-0000-0000-c000-000000000000:Mail.Read");
        Assert.Equal("fail", Run("M365-011", e).Result);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Informational_grants_retain_partial_status_even_when_risky_or_allowlisted(bool allowlisted)
    {
        var evidence = Apps();
        evidence["applications"]![0]!["permissionsComplete"] = false;
        evidence["applications"]![0]!["applicationPermissions"] = new JsonArray("00000003-0000-0000-c000-000000000000:Mail.Read");
        var policy = Policy();
        policy["checks"]!["M365-011"]!["assessmentMode"] = "informational";
        if (allowlisted) policy["checks"]!["M365-011"]!["parameters"]!["allowedApplicationIds"] = new JsonArray(Mailbox);
        var result = RuleEngine.Evaluate(new("M365-011", "test", "collected", JsonSerializer.SerializeToElement(evidence), null, Now),
            "M365-011", JsonSerializer.SerializeToElement(policy));
        Assert.Null(result.Result);
        Assert.Equal("partial_data", result.ReasonCode);
        Assert.Equal("common.unavailable.partial_data", result.Explanation);
    }

    [Fact]
    public void Informational_grants_do_not_invent_partial_status_when_complete()
    {
        var evidence = Apps();
        evidence["applications"]![0]!["applicationPermissions"] = new JsonArray("00000003-0000-0000-c000-000000000000:Mail.Read");
        var policy = Policy(); policy["checks"]!["M365-011"]!["assessmentMode"] = "informational";
        var result = RuleEngine.Evaluate(new("M365-011", "test", "collected", JsonSerializer.SerializeToElement(evidence), null, Now),
            "M365-011", JsonSerializer.SerializeToElement(policy));
        Assert.Null(result.Result);
        Assert.Null(result.ReasonCode);
    }
    [Fact, Invariant("INV-232")]
    public void Unknown_credential_expiry_does_not_pass() => Assert.Equal("unknown", Run("M365-012", Apps()).Result);

    [Theory]
    [InlineData("owner")]
    [InlineData("credentials")]
    [InlineData("expiry")]
    [InlineData("source")]
    public void Informational_application_lifecycle_retains_partial_data_even_when_policy_finds_a_problem(string missing)
    {
        var evidence = Apps();
        var app = evidence["applications"]![0]!;
        app["ownerCount"] = 0; // A finding must not hide a separate missing fact in informational mode.
        app["credentials"]![0]!["expiresAt"] = "2026-10-21T00:00:00Z";
        switch (missing)
        {
            case "owner": app["ownerCount"] = null; break;
            case "credentials": app["credentialsComplete"] = false; break;
            case "expiry": app["credentials"]![0]!["expiresAt"] = null; break;
            case "source": evidence["complete"] = false; break;
        }
        var policy = Policy();
        policy["checks"]!["M365-012"]!["assessmentMode"] = "informational";
        var result = RuleEngine.Evaluate(new("M365-012", "test", "collected", JsonSerializer.SerializeToElement(evidence), null, Now),
            "M365-012", JsonSerializer.SerializeToElement(policy));
        Assert.Null(result.Result);
        Assert.Equal("partial_data", result.ReasonCode);
        Assert.Equal("common.unavailable.partial_data", result.Explanation);
    }

    [Fact]
    public void Informational_application_lifecycle_does_not_invent_a_partial_reason_for_complete_facts()
    {
        var evidence = Apps();
        evidence["applications"]![0]!["credentials"]![0]!["expiresAt"] = "2026-10-21T00:00:00Z";
        var policy = Policy(); policy["checks"]!["M365-012"]!["assessmentMode"] = "informational";
        var result = RuleEngine.Evaluate(new("M365-012", "test", "collected", JsonSerializer.SerializeToElement(evidence), null, Now),
            "M365-012", JsonSerializer.SerializeToElement(policy));
        Assert.Null(result.Result);
        Assert.Null(result.ReasonCode);
    }
    [Fact, Invariant("INV-233")]
    public void Unknown_inbox_rules_do_not_pass()
    {
        var e = Mail(); e["mailboxes"]![0]!["externalInboxRules"] = null;
        Assert.Equal("unknown", Run("SYS-007", e, p => p["expectedMailboxIds"] = new JsonArray(Mailbox)).Result);
        e["mailboxes"]![0]!["forwardingExternal"] = true;
        Assert.Equal("fail", Run("SYS-007", e, p => p["expectedMailboxIds"] = new JsonArray(Mailbox)).Result);
    }
    [Fact, Invariant("INV-234")]
    public void Unknown_smtp_inheritance_does_not_pass()
    {
        var e = Mail(); e["smtpAuthDisabled"] = null;
        Assert.Equal("unknown", Run("SYS-008", e, p => p["expectedMailboxIds"] = new JsonArray(Mailbox)).Result);
    }
    [Fact, Invariant("INV-235")]
    public void Missing_domain_does_not_pass() => Assert.Equal("unknown",
        Run("SYS-009", Mail(), p => p["expectedDomains"] = new JsonArray("example.invalid")).Result);

    /// <summary>MTA-STS and TLS reporting are facts only (owner decision 2026-12-09): with or without them SYS-009 is the same.</summary>
    [Theory]
    [InlineData(null, null)]
    [InlineData("missing", "missing")]
    [InlineData("invalid", "unknown")]
    [InlineData("enforce", "present")]
    public void Mta_sts_and_tls_reporting_do_not_change_the_domain_result(string? mtaSts, string? tlsRpt)
    {
        var e = Mail();
        var domain = new JsonObject { ["name"] = "example.no", ["spf"] = "pass", ["dkim"] = "pass", ["dmarc"] = "pass" };
        if (mtaSts is not null) { domain["mtaSts"] = mtaSts; domain["tlsRpt"] = tlsRpt; }
        e["domains"] = new JsonArray(domain);
        Assert.Equal("pass", Run("SYS-009", e, _ => { }).Result);
        domain["dmarc"] = "fail";
        Assert.Equal("fail", Run("SYS-009", e, _ => { }).Result);
    }

    [Theory]
    [InlineData("SYS-005")]
    [InlineData("SYS-006")]
    public void Missing_or_old_snapshot_cannot_be_a_current_pass(string id)
    {
        var e = Backup(); e["observedAt"] = "2026-09-01T11:00:00Z";
        Assert.Equal("unknown", Run(id, e, p => p["expectedWorkloadIds"] = new JsonArray("backup-1")).Result);
    }
}
