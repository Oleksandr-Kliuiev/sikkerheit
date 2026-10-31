using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class AteraDeliveryTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact, Invariant("INV-222")]
    public async Task Lost_post_response_is_not_replayed_and_reconciliation_checks_customer_and_marker()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        await SeedAsync(host.Scopes, org, host.Clock.GetUtcNow());
        using var key = new TestKey();
        var options = Options(org, key.Path);
        using var handler = new TicketsHandler { LosePost = true };
        using var http = new HttpClient(handler);
        var worker = new AteraTicketWorker(host.Scopes, new AteraTicketClient(http, options), options, host.Clock,
            NullLogger<AteraTicketWorker>.Instance);
        await worker.RunOnceAsync(Ct);
        Assert.Equal(1, handler.Posts);
        Assert.Equal("uncertain", await StateAsync(host.Scopes, org));
        await worker.RunOnceAsync(Ct);
        Assert.Equal(1, handler.Posts);
        Assert.Equal("uncertain", await StateAsync(host.Scopes, org));
        handler.ShowReceipt = true;
        handler.ReceiptCustomer = 99;
        await worker.RunOnceAsync(Ct);
        Assert.Equal("uncertain", await StateAsync(host.Scopes, org));
        handler.ReceiptCustomer = 42;
        await worker.RunOnceAsync(Ct);
        Assert.Equal("created", await StateAsync(host.Scopes, org));
        Assert.Equal(1, handler.Posts);
        Assert.True(handler.Gets >= 3);
    }

    [Fact, Invariant("INV-223")]
    public async Task Delivery_rows_are_invisible_and_unmodifiable_in_another_organization()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        var other = await host.OrganizationAsync("Other");
        await SeedAsync(host.Scopes, org, host.Clock.GetUtcNow());
        await using (var scope = await host.Scopes.OrganizationAsync(org, Ct))
        {
            await AteraDeliveryStore.PrepareAsync(scope, new AteraCustomerMapping { CustomerId = 42, CheckIds = ["M365-010"] },
                "en", host.Clock.GetUtcNow(), Ct);
            await scope.CommitAsync(Ct);
        }
        await using var peer = await host.Scopes.OrganizationAsync(other, Ct);
        await using var count = new NpgsqlCommand("select count(*) from atera_ticket_delivery", peer.Connection, peer.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct));
        await using var change = new NpgsqlCommand("update atera_ticket_delivery set customer_id=99", peer.Connection, peer.Transaction);
        Assert.Equal(0, await change.ExecuteNonQueryAsync(Ct));
    }

    [Fact, Invariant("INV-224")]
    public async Task Dry_run_and_unreviewed_contract_make_no_requests_and_repeats_make_one_outbox_row()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        await SeedAsync(host.Scopes, org, host.Clock.GetUtcNow());
        using var key = new TestKey();
        var options = Options(org, key.Path);
        options.LiveWritesApproved = false;
        using var handler = new TicketsHandler();
        using var http = new HttpClient(handler);
        var worker = new AteraTicketWorker(host.Scopes, new AteraTicketClient(http, options), options, host.Clock,
            NullLogger<AteraTicketWorker>.Instance);
        await worker.RunOnceAsync(Ct);
        await worker.RunOnceAsync(Ct);
        Assert.Equal("pending", await StateAsync(host.Scopes, org));
        Assert.Equal(0, handler.Posts + handler.Gets);
        options.LiveWritesApproved = true;
        options.ApiContractApproved = false;
        await worker.RunOnceAsync(Ct);
        Assert.Equal(0, handler.Posts + handler.Gets);
        options.ApiContractApproved = true;
        await worker.RunOnceAsync(Ct);
        await worker.RunOnceAsync(Ct);
        Assert.Equal(1, handler.Posts);
        Assert.Equal("created", await StateAsync(host.Scopes, org));
    }

    [Fact, Invariant("INV-224")]
    public async Task A_manual_link_prevents_preparation_and_claim_of_a_pending_delivery()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        await SeedAsync(host.Scopes, org, host.Clock.GetUtcNow());
        var mapping = new AteraCustomerMapping { CustomerId = 42, CheckIds = ["M365-010"] };
        await using var scope = await host.Scopes.OrganizationAsync(org, Ct);
        await AteraDeliveryStore.PrepareAsync(scope, mapping, "en", host.Clock.GetUtcNow(), Ct);
        await using (var link = new NpgsqlCommand("""
            update finding set atera_ticket_url='https://app.atera.com/new/ticket/123',
                atera_ticket_linked_at=@now,atera_ticket_linked_by=@actor
            """, scope.Connection, scope.Transaction))
        {
            link.Parameters.AddWithValue("now", host.Clock.GetUtcNow());
            link.Parameters.AddWithValue("actor", Guid.NewGuid());
            await link.ExecuteNonQueryAsync(Ct);
        }
        Assert.Null(await AteraDeliveryStore.ClaimAsync(scope, mapping, host.Clock.GetUtcNow(), Ct));
        await using (var delete = new NpgsqlCommand("delete from atera_ticket_delivery", scope.Connection, scope.Transaction))
            await delete.ExecuteNonQueryAsync(Ct);
        await AteraDeliveryStore.PrepareAsync(scope, mapping, "en", host.Clock.GetUtcNow(), Ct);
        await using var count = new NpgsqlCommand("select count(*) from atera_ticket_delivery", scope.Connection, scope.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct));
    }

    private static AteraTicketOptions Options(Guid org, string path) => new()
    {
        Enabled = true, LiveWritesApproved = true, ApiContractApproved = true, ApiKeyFile = path,
        Customers = new Dictionary<Guid, AteraCustomerMapping> { [org] = new() { CustomerId = 42, CheckIds = ["M365-010"] } },
    };

    private static async Task SeedAsync(DbScopes scopes, Guid org, DateTimeOffset now)
    {
        await using var scope = await scopes.OrganizationAsync(org, Ct);
        var subject = new Subject { OrganizationId = org, Id = Guid.CreateVersion7(), Type = "tenant", Key = Guid.NewGuid().ToString(),
            FirstSeenAt = now, LastSeenAt = now };
        var finding = new Finding { OrganizationId = org, Id = Guid.CreateVersion7(), SubjectId = subject.Id,
            CheckId = "M365-010", OpenedAt = now, LatestObservedAt = now };
        scope.Db.Subjects.Add(subject);
        scope.Db.Findings.Add(finding);
        scope.Db.FindingEvents.Add(new FindingEvent { OrganizationId = org, Id = Guid.CreateVersion7(), FindingId = finding.Id,
            EventType = "opened", Cause = "source_change", OccurredAt = now });
        await scope.CommitAsync(Ct);
    }

    private static async Task<string> StateAsync(DbScopes scopes, Guid org)
    {
        await using var scope = await scopes.OrganizationAsync(org, Ct);
        await using var read = new NpgsqlCommand("select state from atera_ticket_delivery", scope.Connection, scope.Transaction);
        await using var reader = await read.ExecuteReaderAsync(Ct);
        Assert.True(await reader.ReadAsync(Ct));
        var state = reader.GetString(0);
        Assert.False(await reader.ReadAsync(Ct));
        return state;
    }

    private sealed class TestKey : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sikkerheit-atera-test-" + Guid.NewGuid());
        public TestKey()
        {
            File.WriteAllText(Path, "synthetic-atera-bearer-token");
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        public void Dispose() => File.Delete(Path);
    }

    private sealed class TicketsHandler : HttpMessageHandler
    {
        public bool LosePost { get; init; }
        public bool ShowReceipt { get; set; }
        public long ReceiptCustomer { get; set; } = 42;
        public int Posts { get; private set; }
        public int Gets { get; private set; }
        private string _title = "";
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("app.atera.com", request.RequestUri!.Host);
            if (request.Method == HttpMethod.Post)
            {
                Posts++;
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                Assert.Equal(42, body.RootElement.GetProperty("CustomerID").GetInt64());
                _title = body.RootElement.GetProperty("TicketTitle").GetString()!;
                if (LosePost) throw new HttpRequestException("lost synthetic response");
                return Json(new { TicketID = 123, CustomerID = 42 });
            }
            Gets++;
            return Json(new { items = ShowReceipt ? new[] { new { TicketID = 123, CustomerID = ReceiptCustomer, TicketTitle = _title } } : [] });
        }
        private static HttpResponseMessage Json(object body) => new(HttpStatusCode.OK)
            { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
    }
}
