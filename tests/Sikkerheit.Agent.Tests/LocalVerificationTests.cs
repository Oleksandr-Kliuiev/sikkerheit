using System.Net;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Tests;

public sealed class LocalVerificationTests
{
    private const string CheckIns = "/api/v1/agent/check-ins";

    [Fact]
    public async Task Local_request_refreshes_configuration_and_sends_one_full_signed_scan_before_hourly_check_in()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();
        var old = f.Count(CheckIns);
        var device = f.Engine.DeviceId;
        var key = f.Keys.Open()!.PublicKey;
        var policy = f.State.Get(StateKeys.Configuration);
        f.Advance(TimeSpan.FromMinutes(1));
        Assert.True(f.Engine.RequestLocalVerification());
        Assert.False(f.Engine.RequestLocalVerification());
        await f.StepAsync();
        Assert.Equal(old + 1, f.Count(CheckIns));
        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.Equal(2, f.Server.Accepted.Last()["sequence"]!.GetValue<int>());
        Assert.Equal(device, f.Engine.DeviceId);
        Assert.Equal(key, f.Keys.Open()!.PublicKey);
        Assert.Empty(f.Server.SchemaViolations);
        await f.StepAsync(3);
        Assert.Equal(old + 1, f.Count(CheckIns));
        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.NotNull(policy);
    }

    [Fact]
    public async Task Server_request_id_is_preserved_and_repeated_local_signals_coalesce()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();
        var id = Guid.NewGuid().ToString();
        f.Server.PendingScanRequestId = id;
        f.Advance(TimeSpan.FromMinutes(1));
        Parallel.For(0, 20, _ => f.Engine.RequestLocalVerification());
        await f.StepAsync(3);
        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.Equal(id, f.Server.Accepted.Last()["scanRequestId"]!.GetValue<string>());
    }

    [Fact]
    public async Task Fresh_revocation_or_minimum_version_block_cannot_be_bypassed()
    {
        foreach (var revoked in new[] { false, true })
        {
            using var f = new AgentFixture();
            await f.EnrolledAsync();
            if (revoked) f.Server.OrganizationActive = false;
            else f.Server.MinimumAgentVersion = "99.0.0";
            f.Advance(TimeSpan.FromMinutes(1));
            f.Engine.RequestLocalVerification();
            await f.StepAsync(3);
            Assert.Single(f.Server.Accepted);
            Assert.NotEqual(AgentState.Active, f.Engine.State);
        }
    }

    [Fact]
    public async Task Invalid_configuration_and_expired_requests_do_not_start_a_manual_scan_or_poll_repeatedly()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();
        f.Server.ConfigurationOverrides["scanIntervalHours"] = -1;
        var before = f.Count(CheckIns);
        f.Advance(TimeSpan.FromMinutes(1));
        f.Engine.RequestLocalVerification();
        await f.StepAsync(3);
        Assert.Single(f.Server.Accepted);
        Assert.Equal(before + 1, f.Count(CheckIns));
        f.Server.ConfigurationOverrides.Remove("scanIntervalHours");
        f.Advance(TimeSpan.FromMinutes(1));
        f.Engine.RequestLocalVerification();
        f.Advance(TimeSpan.FromMinutes(6));
        await f.StepAsync(2);
        Assert.Single(f.Server.Accepted);
        Assert.Equal(before + 1, f.Count(CheckIns));
    }
}
