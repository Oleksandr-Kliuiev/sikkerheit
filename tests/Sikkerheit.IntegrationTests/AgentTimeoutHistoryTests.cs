using System.Net;
using System.Text.Json;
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
        Assert.Equal("collected", history.GetProperty("latest").GetString());
        Assert.Equal(JsonValueKind.Null, history.GetProperty("lastTimeoutVersion").ValueKind);
        Assert.Equal(JsonValueKind.Null, history.GetProperty("lastCollectedVersion").ValueKind);
        await ChangeFixture("update device set status='revoked', revoked_at=now()");
        var revoked = (await host.Admin.GetAsync(url, "DevicePage")).Body.GetProperty("items")[0];
        Assert.False(revoked.TryGetProperty("timeoutHistory", out _));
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
        var rows = (await Read(option)).GetProperty("timeoutHistory").EnumerateArray()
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
        Assert.False((await Read(option)).TryGetProperty("timeoutHistory", out _));
        Assert.Equal(HttpStatusCode.OK, (await pc.SubmitAsync(pc.Batch(now))).Status);
        Assert.Equal(3, (await Read(option)).GetProperty("timeoutHistory")[0].GetProperty("timeouts").GetInt32());
        await host.MoveToAsync(now.AddDays(7));
        Assert.False((await Read(option)).TryGetProperty("timeoutHistory", out _));
    }
}
