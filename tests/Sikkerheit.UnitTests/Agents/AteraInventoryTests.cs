using System.Net;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.UnitTests.Agents;

public sealed class AteraInventoryTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-27T12:00:00Z");
    private static readonly AteraDeviceBinding Binding = new(Guid.NewGuid(), Guid.NewGuid(), 20, 898, Guid.NewGuid(), "windows");
    private sealed class Clock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class Handler(Func<HttpRequestMessage, object> respond) : HttpMessageHandler
    {
        public List<(string Method, string Uri)> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request.Method.Method, request.RequestUri!.ToString()));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(JsonSerializer.Serialize(respond(request)), Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public void Disabled_is_default_and_explicit_scope_cannot_have_duplicate_or_cross_customer_bindings()
    {
        new AteraInventoryOptions().Validate();
        foreach (var rows in new[] { new[] { Binding, Binding },
                     new[] { Binding, Binding with { AgentId = 899, DeviceId = Guid.NewGuid(), DeviceGuid = Guid.NewGuid(), OrganizationId = Guid.NewGuid() } } })
            Assert.Throws<InvalidOperationException>(() => new AteraInventoryOptions { Enabled = true, ApiKeyFile = "unused", Bindings = rows.ToList() }.Validate());
    }

    [Theory]
    [InlineData("customer")]
    [InlineData("guid")]
    [InlineData("agent")]
    [InlineData("platform")]
    public async Task Wrong_identity_stops_before_patch_reads(string field)
    {
        var handler = new Handler(_ => new
        {
            AgentID = field == "agent" ? 999 : Binding.AgentId, CustomerID = field == "customer" ? 99 : Binding.CustomerId,
            DeviceGuid = field == "guid" ? Guid.NewGuid() : Binding.DeviceGuid, OS = field == "platform" ? "macOS" : "Windows 11",
        });
        await WithClient(handler, async client =>
        {
            await Assert.ThrowsAsync<AteraInventoryException>(() => client.ReadAsync(Binding, TestContext.Current.CancellationToken));
            Assert.Single(handler.Requests);
        });
    }

    [Theory]
    [InlineData(false, "2026-10-27T10:00:00Z", "imported", null)]
    [InlineData(true, "2026-10-27T10:00:00Z", "partial", "patch_data_unavailable")]
    [InlineData(false, null, "partial", "patch_data_unavailable")]
    [InlineData(false, "2026-10-20T10:00:00Z", "stale", "patch_source_stale")]
    [InlineData(false, "2026-10-27T10:00:00", "partial", "invalid_source_timestamp")]
    [InlineData(false, "2026-10-28T10:00:00Z", "partial", "source_timestamp_in_future")]
    public async Task Null_empty_stale_and_unqualified_times_remain_distinct(bool nullRows, string? timestamp, string state, string? reason)
    {
        var handler = new Handler(request => request.RequestUri!.AbsolutePath.EndsWith("/898", StringComparison.Ordinal)
            ? new { AgentID = Binding.AgentId, CustomerID = Binding.CustomerId, DeviceGuid = Binding.DeviceGuid, OS = "Windows 11" }
            : (object)new { deviceGuid = Binding.DeviceGuid, timestamp, availableUpdates = nullRows ? null : Array.Empty<object>(), installedUpdates = nullRows ? null : Array.Empty<object>() });
        await WithClient(handler, async client =>
        {
            var data = await client.ReadAsync(Binding, TestContext.Current.CancellationToken);
            Assert.Equal(state, data.Status);
            Assert.Equal(reason, data.ErrorCode);
            Assert.All(handler.Requests, r => { Assert.Equal("GET", r.Method); Assert.StartsWith("https://api.atera.com/api/v3/agents/", r.Uri, StringComparison.Ordinal); });
            if (state == "imported") Assert.Empty(data.Patches!.Available!);
            if (nullRows) Assert.Null(data.Patches!.Available);
            if (state == "stale") Assert.Equal(DateTimeOffset.Parse(timestamp!), data.Patches!.AvailableAt);
        });
    }

    [Fact]
    public async Task Patch_guid_mismatch_preserves_metadata_as_partial_and_never_claims_zero_updates()
    {
        var handler = new Handler(request => request.RequestUri!.AbsolutePath.EndsWith("/898", StringComparison.Ordinal)
            ? new { AgentID = Binding.AgentId, CustomerID = Binding.CustomerId, DeviceGuid = Binding.DeviceGuid, OS = "Windows 11" }
            : (object)new { deviceGuid = Guid.NewGuid(), timestamp = Now, availableUpdates = Array.Empty<object>() });
        await WithClient(handler, async client =>
        {
            var data = await client.ReadAsync(Binding, TestContext.Current.CancellationToken);
            Assert.Equal("partial", data.Status);
            Assert.Equal("patch_identity_mismatch", data.ErrorCode);
            Assert.Null(data.Patches);
            Assert.Equal(2, handler.Requests.Count);
        });
    }

    [Theory]
    [InlineData("synthetic-token-only-not-a-live-key", "credential_reflected")]
    [InlineData("Windows\nmalformed", "invalid_source_field")]
    public async Task Reflected_credentials_and_control_characters_cannot_enter_inventory(string os, string code)
    {
        var handler = new Handler(_ => new { AgentID = Binding.AgentId, CustomerID = Binding.CustomerId,
            DeviceGuid = Binding.DeviceGuid, OS = os });
        await WithClient(handler, async client =>
        {
            var error = await Assert.ThrowsAsync<AteraInventoryException>(() => client.ReadAsync(Binding, TestContext.Current.CancellationToken));
            Assert.Equal(code, error.Code);
            Assert.Single(handler.Requests);
        });
    }

    [Fact]
    public async Task The_agents_of_a_customer_are_read_page_by_page_and_a_foreign_row_stops_the_read()
    {
        var handler = new Handler(request =>
        {
            var page = request.RequestUri!.Query.Contains("page=2", StringComparison.Ordinal) ? 2 : 1;
            return new
            {
                items = new[] { new { AgentID = 897 + page, CustomerID = 20, MachineName = $"PC-{page}", LastSeen = "2026-10-27T11:00:00Z" } },
                page, totalPages = 2,
            };
        });
        await WithClient(handler, async client =>
        {
            var (agents, complete) = await client.ListCustomerAgentsAsync(20, TestContext.Current.CancellationToken);
            Assert.True(complete);
            Assert.Equal([(898L, "PC-1"), (899L, "PC-2")], agents.Select(a => (a.AgentId, a.MachineName)));
            Assert.All(handler.Requests, r => Assert.StartsWith("https://api.atera.com/api/v3/agents/customer/20?page=", r.Uri, StringComparison.Ordinal));
        });
        var foreign = new Handler(_ => new { items = new[] { new { AgentID = 1, CustomerID = 99, MachineName = "OTHER" } }, page = 1, totalPages = 1 });
        await WithClient(foreign, client => Assert.ThrowsAsync<AteraInventoryException>(() =>
            client.ListCustomerAgentsAsync(20, TestContext.Current.CancellationToken)));
    }

    private static async Task WithClient(Handler handler, Func<AteraInventoryClient, Task> test)
    {
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, "synthetic-token-only-not-a-live-key", TestContext.Current.CancellationToken);
            using var http = new HttpClient(handler);
            await test(new(http, new() { ApiKeyFile = path }, new Clock()));
        }
        finally { File.Delete(path); }
    }
}
