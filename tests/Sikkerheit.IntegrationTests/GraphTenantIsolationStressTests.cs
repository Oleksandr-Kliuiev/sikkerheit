using System.Collections.Concurrent;
using System.Net;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.M365;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class GraphTenantIsolationStressTests(PostgresFixture postgres)
{
    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task Tenant_cooldown_survives_restart_without_blocking_healthy_default_requests(int status)
    {
        await using var source = NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());
        var scopes = new DbScopes(source); var bad = Guid.NewGuid(); var ct = TestContext.Current.CancellationToken;
        using var handler = new TenantHandler(bad, status); using var http = new HttpClient(handler);
        GraphClient Client() => new(http, new Tokens(), new GraphLimiter(new PostgresGraphRateStore(scopes), TimeProvider.System),
            TimeProvider.System, new GraphRetryPolicy());
        async Task CancelBlocked(GraphClient client)
        {
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var request = client.GetAsync(bad, "v1.0/users", GraphLimit.Default, cancel.Token);
            await handler.FirstRequest.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            cancel.CancelAfter(TimeSpan.FromMilliseconds(250));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        }
        await CancelBlocked(Client());
        Assert.Equal(1, handler.Counts.GetValueOrDefault(bad));
        var healthy = Enumerable.Range(0, 16).Select(_ => Guid.NewGuid()).ToArray();
        await Task.WhenAll(healthy.Select(tenant => Client().GetAsync(tenant, "v1.0/users", GraphLimit.Default, ct)));
        await CancelBlocked(Client()); // New limiter/client, same persisted cooldown.
        Assert.Equal(1, handler.Counts.GetValueOrDefault(bad));
        Assert.All(healthy, tenant => Assert.Equal(1, handler.Counts[tenant]));
        var wait = await new PostgresGraphRateStore(scopes).TryAcquireAsync(GraphLimit.Default, bad, 1, ct);
        Assert.InRange(wait.TotalSeconds, 595, 600);
    }

    internal sealed class Tokens : IGraphTokenProvider
    {
        public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) => Task.FromResult(tenantId.ToString());
    }
    internal sealed class TenantHandler(Guid bad, int status) : HttpMessageHandler
    {
        public ConcurrentDictionary<Guid, int> Counts { get; } = new();
        public TaskCompletionSource FirstRequest { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var tenant = Guid.Parse(request.Headers.Authorization!.Parameter!); Counts.AddOrUpdate(tenant, 1, (_, n) => n + 1);
            if (tenant == bad) FirstRequest.TrySetResult();
            var result = new HttpResponseMessage(tenant == bad ? (HttpStatusCode)status : HttpStatusCode.OK)
            { Content = new StringContent(tenant == bad ? "{\"error\":{\"code\":\"synthetic\"}}" : "{\"value\":[]}") };
            if (tenant == bad) result.Headers.TryAddWithoutValidation("Retry-After", "600");
            return Task.FromResult(result);
        }
    }
}
