using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("agent_api")]
public sealed class LinuxAgentApiTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;
    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);
    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-243")]
    public async Task Linux_platform_cannot_be_changed_after_signing_or_reenrollment()
    {
        using var agent = _host.NewAgent();
        var tampered = await agent.EnrollAsync(new() { Platform = "linux", Edit = b => { b["platform"] = "windows"; return b; } });
        Assert.Equal(HttpStatusCode.Unauthorized, tampered.Status);
        await agent.EnrollOkAsync(new() { Platform = "linux" }); await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.Conflict, (await agent.EnrollAsync(new() { Platform = "macos" })).Status);
        Assert.Equal("linux", await _host.ReadAsync(s => s.Db.Devices.Select(d => d.Platform).SingleAsync(AgentHost.Ct)));
    }

    [Fact]
    public async Task Linux_v2_delivers_twelve_facts_and_has_no_Windows_or_Mac_assessments()
    {
        Assert.Equal(HttpStatusCode.Created, (await _host.NewPolicyAsync(p =>
            p["activeCheckIds"] = new JsonArray(AgentPlatforms.Checks("linux").Append("WIN-011").Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()))).Status);
        using var agent = _host.NewAgent(); await agent.EnrollOkAsync(new() { Platform = "linux" }); await agent.StartSessionAsync();
        var config = await agent.CheckInAsync(); Assert.True(config.Status == HttpStatusCode.OK, config.Body.GetRawText());
        Assert.Equal(12, config.Body.GetProperty("activeCheckIds").GetArrayLength());
        Assert.All(config.Body.GetProperty("activeCheckIds").EnumerateArray(), id => Assert.StartsWith("LIN-", id.GetString()));
        var sample = JsonNode.Parse(File.ReadAllText(Path.Combine(InvariantRegistry.Root, "development-package/examples/scan-batch-linux.json")))!;
        var batch = agent.Batch(policyVersion: 2, edit: b =>
        {
            b["observations"] = sample["observations"]!.DeepClone();
            foreach (var item in b["observations"]!.AsArray()) item!["observedAt"] = b["completedAt"]!.DeepClone();
        });
        var submitted = await agent.SubmitAsync(batch);
        Assert.True(submitted.Status == HttpStatusCode.OK, submitted.Body.GetRawText());
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var ids = await _host.ReadAsync(s => s.Db.Assessments.Select(a => a.CheckId).ToListAsync(AgentHost.Ct));
        Assert.Contains("LIN-010", ids);
        Assert.DoesNotContain(ids, id => id.StartsWith("WIN-", StringComparison.Ordinal) || id.StartsWith("MAC-", StringComparison.Ordinal) || id is "SYS-002" or "SYS-003");
        Assert.Equal(12, await _host.ReadAsync(s => s.Db.Observations.CountAsync(o => o.Source == "agent", AgentHost.Ct)));
    }

    [Fact]
    public async Task Linux_rejects_windows_observations_and_v1_capabilities()
    {
        using var agent = _host.NewAgent(); await agent.EnrollOkAsync(new() { Platform = "linux" }); await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await agent.SubmitAsync(agent.Batch())).Status);
        var v1 = await agent.CheckInAsync(b => { b["configSchemaVersion"] = 1; b.Remove("supportedCheckIds"); return b; });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, v1.Status);
    }
}
