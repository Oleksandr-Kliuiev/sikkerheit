using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("agent_api")]
public sealed class MacAgentApiTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;
    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);
    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-208")]
    public async Task Mac_platform_is_signed_immutable_and_rejects_Windows_facts()
    {
        using var mac = _host.NewAgent();
        await mac.EnrollOkAsync(new() { Platform = "macos" });
        await mac.StartSessionAsync();
        var configuration = await mac.CheckInAsync();
        Assert.Equal(HttpStatusCode.OK, configuration.Status);
        Assert.All(configuration.Body.GetProperty("activeCheckIds").EnumerateArray(), id => Assert.StartsWith("MAC-", id.GetString()));
        var rejected = await mac.SubmitAsync(mac.Batch());
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.UnexpectedSubject), (rejected.Status, rejected.Code));
        var switchPlatform = await mac.EnrollAsync(new() { Platform = "windows" });
        Assert.Equal(HttpStatusCode.Conflict, switchPlatform.Status);
        Assert.Equal("macos", await _host.ReadAsync(s => s.Db.Devices.Select(d => d.Platform).SingleAsync(AgentHost.Ct)));
    }

    [Fact]
    public async Task Full_Mac_scan_is_accepted_and_creates_no_Windows_assessments()
    {
        using var mac = _host.NewAgent();
        await mac.EnrollOkAsync(new() { Platform = "macos" });
        await mac.StartSessionAsync();
        var batch = mac.Batch(edit: b =>
        {
            var example = JsonNode.Parse(File.ReadAllText(Path.Combine(InvariantRegistry.Root, "development-package", "examples", "scan-batch-macos.json")))!;
            b["observations"] = example["observations"]!.DeepClone();
            foreach (var observation in b["observations"]!.AsArray()) observation!["observedAt"] = b["completedAt"]!.DeepClone();
        });
        var reply = await mac.SubmitAsync(batch);
        Assert.Equal(HttpStatusCode.OK, reply.Status);
        Assert.Equal(HttpStatusCode.OK, (await mac.SubmitAsync(batch)).Status);
        Assert.NotNull(await _host.ReadAsync(s => s.Db.Devices.Select(d => d.LastFullScanAt).SingleAsync(AgentHost.Ct)));
        var checks = await _host.ReadAsync(s => s.Db.Assessments.Select(a => a.CheckId).ToListAsync(AgentHost.Ct));
        Assert.Contains("MAC-002", checks);
        Assert.DoesNotContain(checks, id => id.StartsWith("WIN-", StringComparison.Ordinal) || id is "SYS-002" or "SYS-003");
    }

    [Fact]
    public async Task Platform_changed_after_signing_cannot_register()
    {
        using var mac = _host.NewAgent();
        var reply = await mac.EnrollAsync(new() { Platform = "macos", Edit = b => { b["platform"] = "windows"; return b; } });
        Assert.Equal(HttpStatusCode.Unauthorized, reply.Status);
    }
}
