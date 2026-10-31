using System.Threading.Channels;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalJobLaneTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    private static async Task Queue(DbScopes scopes,string type,Guid org)
    {
        await using var db=await scopes.PlatformAsync(Ct);
        await JobQueue.EnqueueAsync(db,type,org,null,Guid.NewGuid().ToString("D"),DateTimeOffset.UtcNow,Ct);await db.CommitAsync(Ct);
    }

    [Fact]
    public async Task External_admission_is_shared_between_instances_and_allows_only_one_run_per_organization()
    {
        await using var source=NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());var scopes=new DbScopes(source);
        var org=Guid.NewGuid();await Queue(scopes,"external_dns",org);await Queue(scopes,"external_dns",org);
        await Queue(scopes,"external_dns",Guid.NewGuid());await Queue(scopes,"external_dns",Guid.NewGuid());
        await Queue(scopes,"report_generate",Guid.NewGuid());
        var options=new JobExecutionOptions { ExternalConcurrency=2 };
        var first=await JobClaims.CaptureAsync(scopes,TimeProvider.System,"first",options,"external",Ct);
        var second=await JobClaims.CaptureAsync(scopes,TimeProvider.System,"second",options,"external",Ct);
        Assert.NotNull(first);Assert.NotNull(second);Assert.NotEqual(first.OrganizationId,second.OrganizationId);
        Assert.Null(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"third",options,"external",Ct));
        Assert.NotNull(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"maintenance",options,"maintenance",Ct));
        var snapshot=await JobMonitor.ReadAsync(scopes,DateTimeOffset.UtcNow,Ct);
        Assert.Equal(2,snapshot.Single(l=>l.Lane=="external").Ready);
    }

    [Fact]
    public async Task Hosted_graph_and_maintenance_lanes_work_while_external_slot_is_busy()
    {
        await using var source=NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());var scopes=new DbScopes(source);
        var handlers=new[] { new Blocking("external_dns",scopes),new Blocking("m365_collect",scopes),new Blocking("report_generate",scopes) };
        foreach(var handler in handlers) await Queue(scopes,handler.Type,Guid.NewGuid());
        using var runner=new JobRunner(scopes,handlers,TimeProvider.System,NullLogger<JobRunner>.Instance,
            new JobExecutionOptions { CollectionConcurrency=1,MaintenanceConcurrency=1,ExternalConcurrency=1 });
        await runner.StartAsync(Ct);
        try
        {
            var entered=await Task.WhenAll(handlers.Select(h=>h.Entered.Reader.ReadAsync(Ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5),Ct)));
            Assert.Equal(3,entered.Select(l=>l.Type).Distinct().Count());
        }
        finally
        {
            foreach(var handler in handlers) handler.Release.TrySetResult();
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));await runner.StopAsync(timeout.Token);
        }
    }

    private sealed class Blocking(string type,DbScopes scopes) : IJobHandler
    {
        public string Type=>type;
        public Channel<JobLease> Entered { get; }=Channel.CreateUnbounded<JobLease>();
        public TaskCompletionSource Release { get; }=new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task ExecuteAsync(JobLease lease,CancellationToken ct)
        {
            Entered.Writer.TryWrite(lease);await Release.Task.WaitAsync(ct);
            await using var db=await scopes.PlatformAsync(ct);if(!await lease.HoldAsync(db,ct)) throw new JobLeaseLostException();
            await lease.CompleteAsync(db,ct);await db.CommitAsync(ct);
        }
    }
}
