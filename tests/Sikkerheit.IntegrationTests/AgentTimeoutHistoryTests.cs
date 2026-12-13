using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class AgentTimeoutHistoryTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Historical_scans_do_not_borrow_the_device_version_and_revoked_devices_have_no_history()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var pc = await host.EnrolledAsync("TEST-LEGACY");
        var first = pc.Batch(host.Clock.GetUtcNow().AddHours(-2));
        FakeAgent.MakeUnavailable(first, "WIN-003", "collector_timeout");
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(first)).Status);
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch())).Status);
        var url = $"/api/v1/organizations/{host.Org}/devices?includeTimeoutHistory=true";
        async Task ChangeFixture(string sql)
        {
            await using var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct);
            await using var command = new Npgsql.NpgsqlCommand(sql, scope.Connection, scope.Transaction);
            await command.ExecuteNonQueryAsync(AgentHost.Ct);
            await scope.CommitAsync(AgentHost.Ct);
        }
        await ChangeFixture("update scan_batch set agent_version=null");
        var previous = (await host.Admin.GetAsync(url, "DevicePage")).Body.GetProperty("items")[0];
        Assert.Equal(FakeAgent.DefaultVersion, previous.GetProperty("agentVersion").GetString());
        var history = previous.GetProperty("timeoutHistory")[0];
        var coverage = previous.GetProperty("latestCollection");
        Assert.Equal(JsonValueKind.Null, coverage.GetProperty("agentVersion").ValueKind);
        Assert.False(coverage.GetProperty("matchesRequest").GetBoolean());
        Assert.Equal("collected", history.GetProperty("latest").GetString());
        Assert.Equal(JsonValueKind.Null, history.GetProperty("lastTimeoutVersion").ValueKind);
        Assert.Equal(JsonValueKind.Null, history.GetProperty("lastCollectedVersion").ValueKind);
        await ChangeFixture("update device set status='revoked', revoked_at=now()");
        var revoked = (await host.Admin.GetAsync(url, "DevicePage")).Body.GetProperty("items")[0];
        Assert.False(revoked.TryGetProperty("timeoutHistory", out _));
        Assert.False(revoked.TryGetProperty("latestCollection", out _));
    }

    [Fact]
    public async Task History_counts_attempts_per_batch_and_disappears_after_seven_days()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var pc = await host.EnrolledAsync("TEST-A");
        Assert.Equal(HttpStatusCode.OK, (await pc.CheckInAsync()).Status);
        var other = host.NewAgent("TEST-B", smbiosUuid: Guid.NewGuid().ToString(), machineGuid: Guid.NewGuid().ToString());
        await other.EnrollOkAsync();
        await other.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await other.SubmitAsync(other.Batch())).Status);
        var url = $"/api/v1/organizations/{host.Org}/devices";
        var now = host.Clock.GetUtcNow();
        // The second batch is partial. Its two volume rows still represent one attempt.
        var first = pc.Batch(now.AddMinutes(-5));
        first["agentVersion"] = "0.3.13";
        FakeAgent.MakeUnavailable(first, "WIN-003", "collector_timeout");
        FakeAgent.MakeUnavailable(first, "WIN-024", "collector_timeout");
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(first)).Status);
        Assert.True((await pc.SubmitAsync(first)).Body.GetProperty("duplicate").GetBoolean());
        var second = pc.Batch(now.AddMinutes(-2));
        second["agentVersion"] = "0.3.15";
        FakeAgent.Remove(second, "WIN-002");
        var another = FakeAgent.ObservationOf(second, "WIN-001").DeepClone();
        another["subject"]!["volumeId"] = FakeAgent.Volume.Replace("5f1c", "6f1c", StringComparison.Ordinal);
        another["subject"]!["mountPoint"] = "D:";
        FakeAgent.MakeUnavailable(second, "WIN-001", "collector_timeout");
        second["observations"]!.AsArray().Add(another);
        FakeAgent.MakeUnavailable(second, "WIN-024", "collector_timeout");
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(second)).Status);

        const string option = "?includeTimeoutHistory=true";
        async Task<JsonElement> Read(string suffix)
        {
            var reply = await host.Admin.GetAsync(url + suffix, "DevicePage");
            Assert.Equal(HttpStatusCode.OK, reply.Status);
            var items = reply.Body.GetProperty("items").EnumerateArray().ToArray();
            Assert.False(items.Single(d => d.GetProperty("id").GetGuid() == other.DeviceId).TryGetProperty("timeoutHistory", out _));
            return items.Single(d => d.GetProperty("id").GetGuid() == pc.DeviceId);
        }

        Assert.False((await Read("")).TryGetProperty("timeoutHistory", out _));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await host.Admin.GetAsync(url + "?includeTimeoutHistory=yes")).Status);
        var page = await host.Admin.GetAsync(url + option + "&limit=1", "DevicePage");
        var cursor = Uri.EscapeDataString(page.Body.GetProperty("nextCursor").GetString()!);
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.GetAsync(url + option + "&limit=1&cursor=" + cursor, "DevicePage")).Status);
        Assert.NotEqual(HttpStatusCode.OK, (await host.Admin.GetAsync(url + "?limit=1&cursor=" + cursor)).Status);
        Assert.False((await Read("")).TryGetProperty("latestCollection", out _));
        var rich = await Read(option);
        var coverage = rich.GetProperty("latestCollection");
        Assert.False(coverage.GetProperty("matchesRequest").GetBoolean());
        Assert.Equal("WIN-002", coverage.GetProperty("missingChecks").EnumerateArray().Single().GetString());
        Assert.Equal(coverage.GetProperty("expected").GetInt32() - 1, coverage.GetProperty("reported").GetInt32());
        var volume = coverage.GetProperty("errors").EnumerateArray().Single(e => e.GetProperty("checkId").GetString() == "WIN-001");
        Assert.Equal(2, volume.GetProperty("attempts").GetInt32());
        Assert.Equal(1, volume.GetProperty("failures").GetInt32());
        Assert.Equal(1, volume.GetProperty("consecutiveFailures").GetInt32());
        Assert.Equal("collector_timeout", volume.GetProperty("reasons")[0].GetString());
        var rows = rich.GetProperty("timeoutHistory").EnumerateArray()
            .ToDictionary(v => v.GetProperty("checkId").GetString()!);
        Assert.Equal(3, rows.Count);
        Assert.Equal(2, rows["WIN-001"].GetProperty("attempts").GetInt32());
        Assert.Equal(1, rows["WIN-001"].GetProperty("collected").GetInt32());
        Assert.Equal(1, rows["WIN-001"].GetProperty("timeouts").GetInt32());
        Assert.Equal("collected", rows["WIN-003"].GetProperty("latest").GetString());
        Assert.Equal("0.3.13", rows["WIN-003"].GetProperty("lastTimeoutVersion").GetString());
        Assert.Equal("0.3.15", rows["WIN-003"].GetProperty("lastCollectedVersion").GetString());
        Assert.Equal("0.3.15", rows["WIN-024"].GetProperty("lastTimeoutVersion").GetString());
        Assert.Equal(JsonValueKind.Null, rows["WIN-024"].GetProperty("lastCollectedVersion").ValueKind);
        Assert.Equal(0, rows["WIN-003"].GetProperty("consecutiveTimeouts").GetInt32());
        Assert.Equal(2, rows["WIN-024"].GetProperty("consecutiveTimeouts").GetInt32());
        Assert.Equal(JsonValueKind.Null, rows["WIN-024"].GetProperty("lastCollectedAt").ValueKind);

        // A delayed packet predates both timeouts and cannot end the streak. A newer unavailable result can.
        var late = pc.Batch(now.AddMinutes(-8));
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(late)).Status);
        var history = (await Read(option)).GetProperty("timeoutHistory").EnumerateArray();
        Assert.Equal(2, history.Single(h => h.GetProperty("checkId").GetString() == "WIN-024").GetProperty("consecutiveTimeouts").GetInt32());
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch())).Status);
        var latest = (await Read(option)).GetProperty("timeoutHistory").EnumerateArray()
            .Single(h => h.GetProperty("checkId").GetString() == "WIN-024");
        Assert.Equal("unavailable", latest.GetProperty("latest").GetString());
        Assert.Equal(0, latest.GetProperty("collected").GetInt32());
        Assert.Equal(0, latest.GetProperty("consecutiveTimeouts").GetInt32());

        // Same timestamp, higher sequence. A subsequent untrusted clock hides history until a valid scan arrives.
        var tie = pc.Batch();
        FakeAgent.MakeUnavailable(tie, "WIN-024", "collector_timeout");
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(tie)).Status);
        var newest = (await Read(option)).GetProperty("timeoutHistory")[0];
        Assert.Equal("WIN-024", newest.GetProperty("checkId").GetString());
        Assert.Equal("timeout", newest.GetProperty("latest").GetString());
        Assert.Equal(1, newest.GetProperty("consecutiveTimeouts").GetInt32());
        var skew = pc.Batch(now.AddMinutes(9));
        FakeAgent.MakeUnavailable(skew, "WIN-024", "collector_timeout");
        Assert.True((await pc.SubmitAsync(skew)).Body.GetProperty("clockInconsistent").GetBoolean());
        Assert.False((await Read(option)).TryGetProperty("latestCollection", out _));
        Assert.False((await Read(option)).TryGetProperty("timeoutHistory", out _));
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch(now))).Status);
        Assert.Equal(3, (await Read(option)).GetProperty("timeoutHistory")[0].GetProperty("timeouts").GetInt32());
        await host.MoveToAsync(now.AddDays(7));
        Assert.False((await Read(option)).TryGetProperty("timeoutHistory", out _));
    }

    [Fact]
    public async Task A_complete_scan_can_have_failed_collectors_without_any_timeout_and_recover()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var pc = await host.EnrolledAsync();
        var url = $"/api/v1/organizations/{host.Org}/devices?includeTimeoutHistory=true";
        async Task<JsonElement> Read()
        {
            var device = (await host.Admin.GetAsync(url, "DevicePage")).Body.GetProperty("items")[0];
            Assert.False(device.TryGetProperty("timeoutHistory", out _));
            return device.GetProperty("latestCollection");
        }
        var now = host.Clock.GetUtcNow();
        Assert.Equal(HttpStatusCode.OK, (await pc.CheckInAsync()).Status);
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch(now.AddMinutes(-4)))).Status);
        foreach (var offset in new[] { -3, -2 })
        {
            var batch = pc.Batch(now.AddMinutes(offset));
            FakeAgent.MakeUnavailable(batch, "WIN-012", "temporary_error");
            FakeAgent.MakeUnavailable(batch, "WIN-003", "permission_denied");
            Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(batch)).Status);
        }
        var coverage = await Read();
        Assert.Equal(coverage.GetProperty("expected").GetInt32(), coverage.GetProperty("reported").GetInt32());
        Assert.Empty(coverage.GetProperty("missingChecks").EnumerateArray());
        var errors = coverage.GetProperty("errors").EnumerateArray().ToDictionary(e => e.GetProperty("checkId").GetString()!);
        Assert.Equal("permission_denied", errors["WIN-003"].GetProperty("reasons")[0].GetString());
        Assert.Equal("temporary_error", errors["WIN-012"].GetProperty("reasons")[0].GetString());
        Assert.Equal(3, errors["WIN-012"].GetProperty("attempts").GetInt32());
        Assert.Equal(2, errors["WIN-012"].GetProperty("consecutiveFailures").GetInt32());
        Assert.Equal(FakeAgent.Time(now.AddMinutes(-4)), errors["WIN-012"].GetProperty("lastCollectedAt").GetString());

        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch())).Status);
        Assert.DoesNotContain((await Read()).GetProperty("errors").EnumerateArray(),
            e => e.GetProperty("checkId").GetString() is "WIN-012" or "WIN-003");
    }

    [Fact]
    public async Task An_agent_check_in_after_a_policy_change_does_not_relabel_an_older_scan()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var pc = await host.EnrolledAsync();
        var url = $"/api/v1/organizations/{host.Org}/devices?includeTimeoutHistory=true";
        async Task<JsonElement> Read()
        {
            var page = await host.Admin.GetAsync(url, "DevicePage");
            return page.Body.GetProperty("items")[0].GetProperty("latestCollection");
        }
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch())).Status);
        var original = await Read();
        Assert.Equal(JsonValueKind.Null, original.GetProperty("unsupportedChecks").ValueKind);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, false))).Status);
        var supported = AgentPlatforms.Checks("windows").Order().Take(25).ToArray();
        var reply = await pc.CheckInAsync(body =>
        {
            body["agentVersion"] = "0.3.13";
            body["supportedCheckIds"] = new JsonArray(supported.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            return body;
        });
        Assert.Equal(HttpStatusCode.OK, reply.Status);
        var latest = await Read();
        Assert.Equal(1, latest.GetProperty("policyVersion").GetInt32());
        Assert.Equal(2, latest.GetProperty("currentPolicyVersion").GetInt32());
        Assert.Equal(FakeAgent.DefaultVersion, latest.GetProperty("agentVersion").GetString());
        Assert.Equal(original.GetProperty("expected").GetInt32(), latest.GetProperty("reported").GetInt32());
        Assert.Empty(latest.GetProperty("missingChecks").EnumerateArray());
        Assert.False(latest.GetProperty("matchesRequest").GetBoolean());
        Assert.Equal(AgentPlatforms.Checks("windows").Except(supported).Order(),
            latest.GetProperty("unsupportedChecks").EnumerateArray().Select(id => id.GetString()!));
    }
}
