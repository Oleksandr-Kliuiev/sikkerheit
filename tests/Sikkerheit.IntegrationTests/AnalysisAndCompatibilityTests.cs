using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class AnalysisAndCompatibilityTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Numeric_check_in_values_are_bounded_and_invalid_requests_do_not_mutate_the_device()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = host.NewAgent(); await agent.EnrollOkAsync(); await agent.StartSessionAsync();
        var accepted = await agent.CheckInAsync(p =>
        {
            p["configSchemaVersion"] = JsonNode.Parse("2e0"); p["queueDepth"] = JsonNode.Parse("1e1"); return p;
        });
        Assert.Equal(HttpStatusCode.OK, accepted.Status);
        var before = await host.DeviceAsync(agent.DeviceId!.Value);
        Assert.Equal(10, JsonNode.Parse(before.Telemetry)!["queueDepth"]!.GetValue<int>());
        foreach (var (field, value) in new[] { ("configSchemaVersion", "2147483648"), ("queueDepth", "9223372036854775808"),
                     ("serviceStarts", "1e999"), ("bufferBytes", "0.5") })
        {
            var rejected = await agent.CheckInAsync(p => { p[field] = JsonNode.Parse(value); p["reportedDisplayName"] = "must-not-persist"; return p; });
            Assert.Equal(HttpStatusCode.UnprocessableEntity, rejected.Status);
            Assert.Equal("schema_violation", rejected.Code);
            var after = await host.DeviceAsync(agent.DeviceId.Value);
            Assert.Equal(before.Telemetry, after.Telemetry);
            Assert.Equal(before.DisplayName, after.DisplayName);
            Assert.Equal(before.LastSeenAt, after.LastSeenAt);
        }
    }

    [Fact]
    public async Task Legacy_and_declared_agents_receive_only_supported_checks()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, false));
        var agent = host.NewAgent(); await agent.EnrollOkAsync(); await agent.StartSessionAsync();
        var legacy = await agent.CheckInAsync(p => { p["configSchemaVersion"] = 1; p.Remove("supportedCheckIds"); return p; });
        Assert.Equal(HttpStatusCode.OK, legacy.Status);
        Assert.Equal(1, legacy.Body.GetProperty("configSchemaVersion").GetInt32());
        Assert.Equal(11, legacy.Body.GetProperty("activeCheckIds").GetArrayLength());
        Assert.False(legacy.Body.TryGetProperty("unsupportedCheckIds", out _));
        var current = await agent.CheckInAsync(p => { p["supportedCheckIds"] = new JsonArray("WIN-011", "WIN-999"); return p; });
        Assert.Equal(HttpStatusCode.OK, current.Status);
        Assert.Equal(1, current.Body.GetProperty("activeCheckIds").GetArrayLength());
        Assert.Empty(current.Body.GetProperty("unsupportedCheckIds").EnumerateArray());
        var invalid = await agent.CheckInAsync(p => { p["supportedCheckIds"] = new JsonArray("MAC-009"); return p; });
        Assert.Equal("schema_violation", invalid.Code);
        var quality = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/collection-quality", "CollectionQuality");
        var device = quality.Body.GetProperty("devices")[0];
        Assert.True(device.GetProperty("capabilitiesDeclared").GetBoolean());
        Assert.Equal(Sikkerheit.Contracts.AgentPlatforms.Checks("windows").Count() - 1,
            device.GetProperty("unsupportedCheckIds").GetArrayLength());
    }

    [Fact]
    public async Task Preview_changes_outcomes_without_writing_and_ignores_late_batches()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, true));
        var agent = host.NewAgent(); await agent.EnrollOkAsync(); await agent.StartSessionAsync();
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var late = SyntheticWindowsData.Batch(agent, "risky", completedAt: host.Clock.GetUtcNow().AddHours(-2));
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(late)).Status);
        var (configuration, version) = await host.PolicyAsync();
        configuration["checks"]!["WIN-001"]!["parameters"]!["warnFreeBytes"] = 500L * 1073741824;
        configuration["checks"]!["WIN-001"]!["parameters"]!["criticalFreeBytes"] = 400L * 1073741824;
        var before = await Counts(host);
        var preview = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/policy-impact", new { configuration }, "PolicyImpact", $"\"{version}\"");
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        Assert.Contains(preview.Body.GetProperty("transitions").EnumerateArray(), r => r.GetProperty("checkId").GetString() == "WIN-001"
            && r.GetProperty("before").GetString() == "pass" && r.GetProperty("after").GetString() == "critical");
        Assert.Equal(before, await Counts(host));
        var stale = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/policy-impact", new { configuration }, ifMatch: "\"999\"");
        Assert.Equal(HttpStatusCode.PreconditionFailed, stale.Status);
        var reader = await StaffClient.SignInAsync(host.Factory, "Reader");
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync($"/api/v1/organizations/{host.Org}/policy-impact", new { configuration }, ifMatch: $"\"{version}\"")).Status);
        Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync($"/api/v1/organizations/{host.Org}/collection-quality", "CollectionQuality")).Status);
    }

    private static Task<string> Counts(AgentHost host) => host.ReadAsync(async scope => string.Join('/',
        await scope.Db.PolicyRevisions.CountAsync(AgentHost.Ct), await scope.Db.Assessments.CountAsync(AgentHost.Ct),
        await scope.Db.Findings.CountAsync(AgentHost.Ct), await scope.Db.AuditEvents.CountAsync(AgentHost.Ct)));

    [Fact]
    public async Task Graph_projection_preview_uses_collected_user_facts_and_exclusions()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var tenant = host.Factory.Graph.AddTenant(); var user = tenant.AddUser("synthetic-without-mfa");
        var prefix = $"/api/v1/organizations/{host.Org}";
        Assert.Equal(HttpStatusCode.Created, (await host.Admin.PostAsync(prefix + "/m365-connection/consent", new { tenantHint = tenant.TenantId.ToString() })).Status);
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsync(prefix + "/m365-connection/verify", new { })).Status);
        await host.RunJobsAsync();
        var (configuration, version) = await host.PolicyAsync();
        configuration["m365"]!["excludedUserIds"] = new JsonArray(user.Id.ToString());
        var before = await Counts(host);
        var preview = await host.Admin.PostAsync(prefix + "/policy-impact", new { configuration }, "PolicyImpact", $"\"{version}\"");
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        Assert.Contains(preview.Body.GetProperty("transitions").EnumerateArray(), r => r.GetProperty("checkId").GetString() == "M365-001"
            && r.GetProperty("before").GetString() == "warning" && r.GetProperty("after").GetString() == "not_applicable");
        Assert.Equal(before, await Counts(host));
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin.GetAsync($"/api/v1/organizations/{Guid.NewGuid()}/collection-quality")).Status);
    }
}
