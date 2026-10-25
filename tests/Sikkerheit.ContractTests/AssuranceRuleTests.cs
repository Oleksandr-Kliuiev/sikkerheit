using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class AssuranceRuleTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);
    private const string Mailbox = "11111111-1111-4111-8111-111111111111";
    private static JsonNode Policy() => JsonNode.Parse(new PolicyRules(new ContractSchemas()).DefaultConfiguration)!;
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
    [Fact, Invariant("INV-232")]
    public void Unknown_credential_expiry_does_not_pass() => Assert.Equal("unknown", Run("M365-012", Apps()).Result);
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

    [Theory]
    [InlineData("SYS-005")]
    [InlineData("SYS-006")]
    public void Missing_or_old_snapshot_cannot_be_a_current_pass(string id)
    {
        var e = Backup(); e["observedAt"] = "2026-09-01T11:00:00Z";
        Assert.Equal("unknown", Run(id, e, p => p["expectedWorkloadIds"] = new JsonArray("backup-1")).Result);
    }
}
