using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalJobDeferralTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    private sealed class AdmissionHandler(DbScopes scopes,TestClock clock) : IJobHandler
    {
        public string Type=>"external_dns";
        internal bool Busy=true;
        public async Task ExecuteAsync(JobLease lease,CancellationToken ct)
        {
            await using var db=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
            if(Busy)
            {
                await lease.DeferAsync(db,clock.GetUtcNow(),TimeSpan.FromSeconds(2),ct);
                await db.CommitAsync(ct);throw new JobDeferredException(lease.JobId,lease.Token);
            }
            if(!await lease.HoldActiveAsync(db,clock.GetUtcNow(),ct)) throw new JobLeaseLostException();
            await lease.CompleteAsync(db,ct);await db.CommitAsync(ct);
        }
    }

    [Fact]
    public async Task Busy_deferral_commits_queued_without_failure_attempts_or_failed_outcome_and_later_runs_normally()
    {
        await using var source=NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());var scopes=new DbScopes(source);
        var clock=new TestClock();clock.Freeze(DateTimeOffset.Parse("2026-10-30T10:00:00Z"));var org=Guid.NewGuid();var input=Guid.NewGuid().ToString("D");
        await using(var db=await scopes.OrganizationAsync(org,Ct))
        { await JobQueue.EnqueueAsync(db,"external_dns",org,input,null,clock.GetUtcNow(),Ct);await db.CommitAsync(Ct); }
        var outcomes=new ConcurrentBag<string>();using var listener=new MeterListener();
        listener.InstrumentPublished=(instrument,owner)=> { if(instrument.Meter.Name==JobMetrics.MeterName && instrument.Name=="sikkerheit.jobs.executions") owner.EnableMeasurementEvents(instrument); };
        listener.SetMeasurementEventCallback<long>((_,_,tags,_)=>
        { var value=tags.ToArray();if(value.Any(t=>t.Key=="lane" && Equals(t.Value,"external"))) outcomes.Add(value.Single(t=>t.Key=="outcome").Value!.ToString()!); });listener.Start();
        var handler=new AdmissionHandler(scopes,clock);
        using var runner=new JobRunner(scopes,[handler],clock,NullLogger<JobRunner>.Instance,new());
        Assert.True(await runner.RunOnceAsync(Ct));
        await using(var db=await scopes.OrganizationAsync(org,Ct))
        await using(var query=new NpgsqlCommand("select state,attempts,last_error,completed_at,lease_until,lease_owner,next_attempt_at from job where organization_id=@org and input_id=@input",db.Connection,db.Transaction))
        {
            query.Parameters.AddWithValue("org",org);query.Parameters.AddWithValue("input",input);
            await using var row=await query.ExecuteReaderAsync(Ct);Assert.True(await row.ReadAsync(Ct));
            Assert.Equal("queued",row.GetString(0));Assert.Equal(0,row.GetInt32(1));
            for(var i=2;i<=5;i++) Assert.True(row.IsDBNull(i));
            Assert.Equal(clock.GetUtcNow().AddSeconds(2),row.GetFieldValue<DateTimeOffset>(6));
        }
        Assert.Contains("deferred",outcomes);Assert.False(await runner.RunOnceAsync(Ct));
        clock.Freeze(clock.GetUtcNow().AddSeconds(3));handler.Busy=false;
        Assert.True(await runner.RunOnceAsync(Ct));
        await using var final=await scopes.OrganizationAsync(org,Ct);
        await using var state=new NpgsqlCommand("select state='succeeded' and attempts=1 and last_error is null from job where organization_id=@org and input_id=@input",final.Connection,final.Transaction);
        state.Parameters.AddWithValue("org",org);state.Parameters.AddWithValue("input",input);Assert.Equal(true,await state.ExecuteScalarAsync(Ct));
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("token")]
    [InlineData("organization")]
    [InlineData("delay")]
    public async Task Stale_or_misbound_claim_never_defers_another_execution(string fault)
    {
        await using var source=NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());var scopes=new DbScopes(source);
        var now=DateTimeOffset.UtcNow;var org=Guid.NewGuid();
        await using(var db=await scopes.OrganizationAsync(org,Ct))
        { await JobQueue.EnqueueAsync(db,"external_dns",org,Guid.NewGuid().ToString("D"),null,now,Ct);await db.CommitAsync(Ct); }
        var lease=(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"synthetic",new(),"external",Ct))!;
        if(fault=="expired")
        {
            await using var db=await scopes.OrganizationAsync(org,Ct);
            await using var expire=new NpgsqlCommand("update job set lease_until=@now where id=@id",db.Connection,db.Transaction);
            expire.Parameters.AddWithValue("now",now);expire.Parameters.AddWithValue("id",lease.JobId);await expire.ExecuteNonQueryAsync(Ct);await db.CommitAsync(Ct);
        }
        if(fault=="token") lease=lease with { Token=lease.Token+1 };
        await using(var attempt=await scopes.OrganizationAsync(fault=="organization" ? Guid.NewGuid() : org,Ct))
            await Assert.ThrowsAsync<JobLeaseLostException>(()=>lease.DeferAsync(attempt,DateTimeOffset.UtcNow,
                TimeSpan.FromSeconds(fault=="delay" ? 31 : 2),Ct));
        await using var inspect=await scopes.OrganizationAsync(org,Ct);
        await using var query=new NpgsqlCommand("select state='running' and attempts=1 from job where id=@id",inspect.Connection,inspect.Transaction);
        query.Parameters.AddWithValue("id",lease.JobId);Assert.Equal(true,await query.ExecuteScalarAsync(Ct));
    }
}
