using System.Collections.Concurrent;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.M365;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class GraphCooldownJobTests(PostgresFixture postgres)
{
    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task Reconstructed_workers_reclaim_a_cancelled_lease_without_a_retry_storm_and_finish_healthy_jobs(int status)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var source = NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());
        var scopes = new DbScopes(source); var bad = Guid.NewGuid();
        using var transport = new GraphTenantIsolationStressTests.TenantHandler(bad, status);
        using var http = new HttpClient(transport);
        GraphClient Client() => new(http, new GraphTenantIsolationStressTests.Tokens(),
            new GraphLimiter(new PostgresGraphRateStore(scopes), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        JobRunner Runner(Handler handler) => new(scopes, [handler], TimeProvider.System, NullLogger<JobRunner>.Instance,
            new JobExecutionOptions { CollectionConcurrency = 2, MaintenanceConcurrency = 1 });
        async Task Enqueue(Guid org)
        {
            await using var scope = await scopes.PlatformAsync(ct);
            await JobQueue.EnqueueAsync(scope, "m365_collect", org, null, Guid.NewGuid().ToString(), DateTimeOffset.UtcNow, ct);
            await scope.CommitAsync(ct);
        }
        await Enqueue(bad);
        using (var first = Runner(new Handler(scopes, Client())))
        using (var stop = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            var work = first.RunOnceAsync(stop.Token);
            await transport.FirstRequest.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            // Wait until Retry-After is committed before stopping the first worker.
            var store = new PostgresGraphRateStore(scopes);
            for (var n = 0; ; n++)
            {
                if ((await store.TryAcquireAsync(GraphLimit.Default, bad, 1, ct)).TotalSeconds > 590) break;
                Assert.True(n < 100, "Cooldown was not persisted");
                await Task.Delay(20, ct);
            }
            stop.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => work);
        }
        // Model elapsed lease time explicitly; neither production clock nor Graph cooldown is advanced.
        await using (var scope = await scopes.PlatformAsync(ct))
        {
            await using var expire = new NpgsqlCommand("update job set lease_until = now() - interval '1 second' where state = 'running'", scope.Connection, scope.Transaction);
            Assert.Equal(1, await expire.ExecuteNonQueryAsync(ct)); await scope.CommitAsync(ct);
        }
        var handler = new Handler(scopes, Client());
        using var second = Runner(handler);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var blocked = second.RunOnceAsync(cancel.Token);
        await handler.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        var healthy = Enumerable.Range(0, 16).Select(_ => Guid.NewGuid()).ToArray();
        foreach (var tenant in healthy) await Enqueue(tenant);
        try
        {
            foreach (var tenant in healthy) Assert.True(await second.RunOnceAsync(ct).WaitAsync(TimeSpan.FromSeconds(10), ct));
            Assert.Equal(16, handler.Completed.Count);
            Assert.All(healthy, tenant => Assert.Equal(1, transport.Counts[tenant]));
            Assert.Equal(1, transport.Counts[bad]);
            await using var scope = await scopes.PlatformAsync(ct);
            await using var read = new NpgsqlCommand("select count(*) from job where state = 'succeeded'", scope.Connection, scope.Transaction);
            Assert.Equal(16L, await read.ExecuteScalarAsync(ct));
        }
        finally { cancel.Cancel(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => blocked);
    }

    private sealed class Handler(DbScopes scopes, GraphClient graph) : IJobHandler
    {
        public string Type => "m365_collect";
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ConcurrentBag<Guid> Completed { get; } = [];
        public async Task ExecuteAsync(JobLease lease, CancellationToken ct)
        {
            Entered.TrySetResult();
            await graph.GetAsync(lease.OrganizationId!.Value, "v1.0/users", GraphLimit.Default, ct);
            await using var scope = await scopes.PlatformAsync(ct);
            Assert.True(await lease.HoldAsync(scope, ct));
            await lease.CompleteAsync(scope, ct); await scope.CommitAsync(ct);
            Completed.Add(lease.OrganizationId.Value);
        }
    }
}
