using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Platform;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class AteraInventoryWorkerTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    [Invariant("INV-278")]
    public async Task Disabled_or_ambiguous_configuration_cannot_collect()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        using var handler = new Replies([], host.Clock);
        using var http = new HttpClient(handler);
        var options = new AteraInventoryOptions();
        var worker = Worker(host, http, options);
        Assert.Equal(0, await worker.RunOnceAsync(Ct));
        Assert.Equal(0, handler.Calls);
        options.Enabled = true;
        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    [Fact]
    [Invariant("INV-279")]
    [Invariant("INV-280")]
    [Invariant("INV-281")]
    [Invariant("INV-283")]
    public async Task Three_device_cycles_are_scoped_idempotent_and_cannot_forge_security_results()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var bindings = new List<AteraDeviceBinding>();
        for (var n = 0; n < 3; n++)
        {
            var agent = host.NewAgent("LAB" + n, smbiosUuid: Guid.NewGuid().ToString(), machineGuid: Guid.NewGuid().ToString());
            bindings.Add(new(host.Org, await agent.EnrollOkAsync(), 20, 890 + n, Guid.NewGuid(), "windows"));
        }
        var key = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(key, "synthetic-token-not-a-live-key", Ct);
            var options = new AteraInventoryOptions { Enabled = true, ApiKeyFile = key, IntervalMinutes = 5, Bindings = bindings };
            using var handler = new Replies(bindings, host.Clock);
            using var http = new HttpClient(handler);
            var worker = Worker(host, http, options);
            Assert.Equal(1, (await Task.WhenAll(worker.RunOnceAsync(Ct), worker.RunOnceAsync(Ct))).Sum());
            Assert.Equal(0, await worker.RunOnceAsync(Ct));
            Assert.Equal(9, handler.Calls);
            await using (var scope = await host.Scopes.OrganizationAsync(host.Org, Ct))
            {
                var first = await AteraInventoryStore.LatestAsync(scope, options, host.Clock.GetUtcNow(), Ct);
                Assert.Equal(3, first.Count);
                Assert.All(first.Values, d => { Assert.Equal("imported", d.Status); Assert.Single(d.Patches!.Available!); });
                Assert.Equal(1L, await Scalar(scope, "select count(*) from atera_inventory_run"));
            }
            var page = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices", "DevicePage");
            Assert.Equal(3, page.Body.GetProperty("items").GetArrayLength());
            Assert.All(page.Body.GetProperty("items").EnumerateArray(), d => Assert.Equal("imported", d.GetProperty("atera").GetProperty("status").GetString()));
            host.Clock.Set(host.Clock.GetUtcNow().AddMinutes(5));
            handler.Empty = true;
            handler.BadAgent = bindings[0].AgentId;
            handler.NullAgent = bindings[1].AgentId;
            Assert.Equal(1, await worker.RunOnceAsync(Ct));
            Assert.Equal(16, handler.Calls); // Wrong customer's record is rejected before either patch GET.
            await using var db = await host.Scopes.OrganizationAsync(host.Org, Ct);
            var latest = await AteraInventoryStore.LatestAsync(db, options, host.Clock.GetUtcNow(), Ct);
            Assert.Equal("failed", latest[bindings[0].DeviceId].Status);
            Assert.Equal("identity_mismatch", latest[bindings[0].DeviceId].ErrorCode);
            Assert.Equal("partial", latest[bindings[1].DeviceId].Status);
            Assert.Null(latest[bindings[1].DeviceId].Patches!.Available);
            Assert.Empty(latest[bindings[2].DeviceId].Patches!.Available!);
            Assert.Equal(2L, await Scalar(db, "select count(*) from atera_inventory_run"));
            Assert.Equal(0L, await Scalar(db, "select count(*) from observation"));
            Assert.Equal(0L, await Scalar(db, "select count(*) from assessment"));
            Assert.Equal(0L, await Scalar(db, "select count(*) from finding"));
            Assert.Equal(0L, await Scalar(db, "select count(*) from scan_request"));
            Assert.Equal(1, await db.Db.PolicyRevisions.CountAsync(Ct));
            await using var original = new NpgsqlCommand("select document::text from atera_inventory_run order by started_at limit 1", db.Connection, db.Transaction);
            var saved = JsonSerializer.Deserialize<AteraInventorySnapshot>((string)(await original.ExecuteScalarAsync(Ct))!, ApiJson.Options)!;
            Assert.All(saved.Devices, d => Assert.Single(d.Patches!.Available!));
            options.StopAt = host.Clock.GetUtcNow();
            host.Clock.Set(host.Clock.GetUtcNow().AddMinutes(5));
            Assert.Equal(0, await worker.RunOnceAsync(Ct));
            Assert.Equal(16, handler.Calls);
        }
        finally { File.Delete(key); }
    }

    private static AteraInventoryWorker Worker(AgentHost host, HttpClient http, AteraInventoryOptions options) =>
        new(host.Scopes, new(http, options, host.Clock), options, host.Clock, NullLogger<AteraInventoryWorker>.Instance);

    internal static async Task<long> Scalar(Sikkerheit.Host.Data.DbScope db, string sql)
    {
        await using var command = new NpgsqlCommand(sql, db.Connection, db.Transaction);
        return (long)(await command.ExecuteScalarAsync(Ct))!;
    }

    private sealed class Replies(List<AteraDeviceBinding> bindings, TimeProvider clock) : HttpMessageHandler
    {
        public int Calls;
        public bool Empty;
        public long? BadAgent;
        public long? NullAgent;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("api.atera.com", request.RequestUri!.Host);
            var path = request.RequestUri.AbsolutePath;
            var binding = bindings.Single(b => path.EndsWith("/" + b.AgentId, StringComparison.Ordinal)
                || path.Contains("/" + b.DeviceGuid + "/", StringComparison.Ordinal));
            object data = path.EndsWith("/" + binding.AgentId, StringComparison.Ordinal)
                ? new { AgentID = binding.AgentId, CustomerID = BadAgent == binding.AgentId ? 99 : 20, binding.DeviceGuid, OS = "Windows 11", AgentName = "LAB" }
                : new { deviceGuid = binding.DeviceGuid, timestamp = clock.GetUtcNow(),
                    availableUpdates = NullAgent == binding.AgentId ? null : Empty ? [] : new[] { new { name = "Update", @class = "Software" } },
                    installedUpdates = Array.Empty<object>() };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(data)) });
        }
    }
}
