using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Tests;

public sealed class EngineHappyPathTests
{
    [Fact]
    public async Task Keyless_windows_agent_waits_for_portal_approval_then_uses_the_claimed_device()
    {
        using var f = new AgentFixture();
        Guid requestId = default;
        var approved = false;
        f.Server.Script("/api/v1/agent/pending-registrations", request =>
        {
            var body = System.Text.Json.JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            requestId = body.RootElement.GetProperty("registrationRequestId").GetGuid();
            return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.Created)
            {
                Content = System.Net.Http.Json.JsonContent.Create(new { requestId, expiresAt = f.Time.GetUtcNow().AddHours(24) }),
            };
        });
        await f.StepAsync();
        Assert.NotEqual(Guid.Empty, requestId);
        Assert.Equal(requestId.ToString("D"), f.State.Get(StateKeys.PendingApprovalId));
        Assert.Null(f.Engine.DeviceId);
        f.Restart();
        var claimPath = $"/api/v1/agent/pending-registrations/{requestId:D}/claim";
        var deviceId = Guid.NewGuid();
        f.Server.Script(claimPath, _ => new System.Net.Http.HttpResponseMessage(approved
            ? System.Net.HttpStatusCode.Created : System.Net.HttpStatusCode.Accepted)
        {
            Content = System.Net.Http.Json.JsonContent.Create(approved
                ? new { status = "claimed", deviceId = (Guid?)deviceId }
                : new { status = "pending", deviceId = (Guid?)null }),
        });
        f.Advance(TimeSpan.FromMinutes(1));
        await f.StepAsync();
        Assert.Null(f.Engine.DeviceId);
        Assert.Empty(f.Server.Accepted);
        approved = true;
        f.Advance(TimeSpan.FromMinutes(1));
        await f.StepAsync();
        Assert.Equal(deviceId.ToString("D"), f.Engine.DeviceId);
        Assert.Equal(AgentState.Active, f.Engine.State);
        Assert.Null(f.State.Get(StateKeys.PendingApprovalId));
    }

    [Fact]
    public async Task Key_file_is_saved_protected_and_deleted_and_the_agent_registers_and_sends_the_first_batch()
    {
        using var f = new AgentFixture();
        f.DropKeyFile();

        await f.StepAsync(4);

        Assert.False(File.Exists(f.Paths.IncomingKeyFile));
        Assert.True(File.Exists(f.Paths.ProtectedKeyFile));
        Assert.DoesNotContain(f.OrganizationKey, File.ReadAllText(f.Paths.ProtectedKeyFile, System.Text.Encoding.Latin1));
        Assert.Equal(AgentState.Active, f.Engine.State);
        Assert.Single(f.Server.Devices);
        Assert.Equal(f.Server.Devices.Keys.Single(), f.Engine.DeviceId);
        Assert.Single(f.Server.Accepted);
        Assert.Equal(0, f.Buffer.Count);
        Assert.Empty(f.Server.SchemaViolations);
    }

    [Fact]
    public async Task Full_batch_has_an_observation_for_every_active_check_and_the_os_volume_subject()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();

        var batch = f.Server.Accepted.Single();
        var ids = batch["observations"]!.AsArray().Select(o => o!["checkId"]!.GetValue<string>()).ToList();

        Assert.Equal(StubCollectors.CheckIds, ids);
        Assert.Equal(1, batch["sequence"]!.GetValue<int>());
        Assert.Equal("2.0", batch["schemaVersion"]!.GetValue<string>());
        Assert.Equal(FakeVolume.Os.VolumeId, batch["observations"]![0]!["subject"]!["volumeId"]!.GetValue<string>());
    }

    [Fact]
    public async Task Planned_collection_waits_60_minutes_after_boot()
    {
        using var f = new AgentFixture();
        f.Probe.BootTime = AgentFixture.Start - TimeSpan.FromMinutes(10);
        await f.EnrolledAsync();

        Assert.Empty(f.Server.Accepted);
        Assert.Equal(0, f.Buffer.Count);

        f.Advance(TimeSpan.FromMinutes(51));
        await f.StepAsync(2);

        Assert.Single(f.Server.Accepted);
    }

    [Fact]
    public async Task Check_in_carries_the_telemetry_and_the_fingerprint()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();

        var checkIn = f.Server.Devices.Values.Single().LastCheckIn!;

        Assert.Equal("0.1.0", checkIn["agentVersion"]!.GetValue<string>());
        Assert.Equal(2, checkIn["configSchemaVersion"]!.GetValue<int>());
        Assert.Equal(Sikkerheit.Contracts.AgentPlatforms.Checks("windows"),
            checkIn["supportedCheckIds"]!.AsArray().Select(id => id!.GetValue<string>()));
        Assert.Equal(1, checkIn["serviceStarts"]!.GetValue<int>());
        Assert.Equal("PC-TEST-01", checkIn["reportedDisplayName"]!.GetValue<string>());
        Assert.Equal(64, checkIn["machineFingerprint"]!.GetValue<string>().Length);
        Assert.False(checkIn["configRejected"]!.GetValue<bool>());
        Assert.Null(checkIn["lastCrashAt"]);
    }

    [Fact]
    public async Task Second_scan_runs_after_the_interval_with_the_next_sequence()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();

        f.Advance(TimeSpan.FromHours(25));
        await f.StepAsync(3);

        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.Equal(2, f.Server.Accepted[1]["sequence"]!.GetValue<int>());
    }

    [Fact]
    public async Task Pending_scan_request_makes_an_immediate_scan_with_the_scan_request_id()
    {
        using var f = new AgentFixture();
        await f.EnrolledAsync();
        var request = Guid.NewGuid().ToString("D");
        f.Server.PendingScanRequestId = request;

        f.Advance(TimeSpan.FromHours(5)); // the next check-in brings the request
        await f.StepAsync(4);

        Assert.Equal(request, f.Server.Accepted.Last()["scanRequestId"]!.GetValue<string>());
    }

    [Fact]
    public async Task Hourly_policy_is_adopted_at_the_previous_check_in_and_survives_restart_without_hourly_scans()
    {
        const string checkIns = "/api/v1/agent/check-ins";
        using var f = new AgentFixture();
        await f.EnrolledAsync(); // Existing configuration checks in every four hours.
        var previousCheckIns = f.Count(checkIns);
        f.Server.ConfigurationOverrides["checkInIntervalHours"] = 1;
        f.Server.PolicyVersion++;

        f.Advance(TimeSpan.FromHours(4) - TimeSpan.FromSeconds(1));
        await f.StepAsync();
        Assert.Equal(previousCheckIns, f.Count(checkIns));
        Assert.Single(f.Server.Accepted);

        f.Advance(TimeSpan.FromSeconds(1));
        await f.StepAsync();
        Assert.Equal(previousCheckIns + 1, f.Count(checkIns));
        Assert.Equal(1, f.Engine.Configuration!.CheckInIntervalHours);
        Assert.Equal(24, f.Engine.Configuration.ScanIntervalHours);
        Assert.Single(f.Server.Accepted);

        f.Restart();
        var request = Guid.NewGuid().ToString("D");
        f.Server.PendingScanRequestId = request;
        f.Advance(TimeSpan.FromHours(1) - TimeSpan.FromSeconds(1));
        await f.StepAsync();
        Assert.Equal(previousCheckIns + 1, f.Count(checkIns));
        Assert.Single(f.Server.Accepted);

        f.Advance(TimeSpan.FromSeconds(1));
        await f.StepAsync(2);
        Assert.Equal(previousCheckIns + 2, f.Count(checkIns));
        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.Equal(request, f.Server.Accepted.Last()["scanRequestId"]!.GetValue<string>());
        Assert.Empty(f.Server.SchemaViolations);
    }
}
