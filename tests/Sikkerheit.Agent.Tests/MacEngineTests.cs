using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

public sealed class MacEngineTests
{
    private static AgentFixture Fixture()
    {
        var ids = AgentPlatforms.Checks("macos").ToArray();
        var fixture = new AgentFixture(() => [.. ids.Select(id => (ICollector)new StubCollector(id,
            _ => CollectorOutcome.Unavailable(ReasonCodes.PermissionDenied)))], platform: "macos");
        fixture.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        return fixture;
    }

    [Fact]
    public async Task Mac_runtime_registers_signed_platform_and_sends_only_device_subjects()
    {
        using var fixture = Fixture();
        await fixture.EnrolledAsync();
        Assert.Equal(AgentState.Active, fixture.Engine.State);
        Assert.Empty(fixture.Server.SchemaViolations);
        var batch = Assert.Single(fixture.Server.Accepted);
        Assert.Equal(AgentPlatforms.Checks("macos").Count(), batch["observations"]!.AsArray().Count);
        Assert.All(batch["observations"]!.AsArray(), observation =>
        {
            Assert.StartsWith("MAC-", observation!["checkId"]!.GetValue<string>());
            Assert.Equal("device", observation["subject"]!["type"]!.GetValue<string>());
            Assert.Equal("unavailable", observation["collectionStatus"]!.GetValue<string>());
        });
        var enrollment = fixture.Server.Requests.First(r => r.Path.EndsWith("/enrollments", StringComparison.Ordinal));
        Assert.Equal("macos", enrollment.Json["platform"]!.GetValue<string>());
    }

    [Fact]
    public async Task Mac_offline_buffer_survives_engine_restart_and_recovers_in_order()
    {
        using var fixture = Fixture();
        await fixture.EnrolledAsync();
        var device = fixture.Engine.DeviceId;
        var key = fixture.Keys.Open()!.PublicKey;
        fixture.Server.Script("/api/v1/agent/challenges", _ => throw new HttpRequestException("offline"));
        for (var day = 0; day < 3; day++) { fixture.Advance(TimeSpan.FromHours(25)); await fixture.StepAsync(3); }
        Assert.True(fixture.Buffer.Count >= 2);
        fixture.Restart();
        Assert.Equal(device, fixture.Engine.DeviceId);
        Assert.Equal(key, fixture.Keys.Open()!.PublicKey);
        Assert.True(fixture.Buffer.Count >= 2);
        fixture.Server.ClearScripts();
        fixture.Advance(TimeSpan.FromHours(2));
        await fixture.StepAsync(8);
        Assert.Equal(0, fixture.Buffer.Count);
        var sequences = fixture.Server.Accepted.Select(b => b["sequence"]!.GetValue<long>()).ToArray();
        Assert.Equal(sequences.Order(), sequences);
    }

    [Fact]
    public async Task Mac_rejects_Windows_configuration_and_keeps_last_good_snapshot()
    {
        using var fixture = Fixture();
        await fixture.EnrolledAsync();
        fixture.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray("WIN-011");
        fixture.Advance(TimeSpan.FromHours(5));
        await fixture.StepAsync(3);
        Assert.True(fixture.State.GetBool(StateKeys.ConfigRejected));
        Assert.All(fixture.Engine.Configuration!.ActiveCheckIds, id => Assert.StartsWith("MAC-", id));
        fixture.Restart();
        Assert.All(fixture.Engine.Configuration!.ActiveCheckIds, id => Assert.StartsWith("MAC-", id));
    }
}
