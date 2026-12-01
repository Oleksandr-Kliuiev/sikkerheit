using System.Diagnostics;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalManagedLockWaitTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("reserve",600)]
    [InlineData("receipt",600)]
    [InlineData("reserve",120)]
    [InlineData("receipt",120)]
    public async Task Execution_authority_is_rechecked_after_a_proven_lock_wait(string operation,int seconds)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        var evidence=await f.EvidenceAsync(lease);
        await using var blocker=await f.Scopes.OrganizationAsync(f.Org,Ct);
        Assert.NotNull(await OrganizationLifecycle.LockAsync(blocker,Ct));
        await using var pid=new NpgsqlCommand("select pg_backend_pid()",blocker.Connection,blocker.Transaction);
        var holder=(int)(await pid.ExecuteScalarAsync(Ct))!;
        Task processing=operation=="reserve" ? f.Authority(lease).ReserveAsync("dns",new string('d',64),Ct) : f.CompleteAsync(lease,evidence);
        var blocked=await BlockedByAsync(f.Scopes,holder);
        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(seconds));
        await blocker.CommitAsync(Ct);
        if (seconds==600) await Assert.ThrowsAsync<JobLeaseLostException>(()=>processing);
        else Assert.Equal("execution_deadline",(await Assert.ThrowsAsync<ExternalValidationException>(()=>processing)).Code);
        Assert.True(blocked,"pg_blocking_pids must prove the authority was waiting for our held organization row");
        Assert.Equal(0,(await f.ExecutionAsync()).DnsRequests);
        await using var verify=await f.Scopes.OrganizationAsync(f.Org,Ct);
        Assert.Null((await ExternalIntake.FindAsync(verify,f.Run,Ct))!.SourceKind);
    }

    private static async Task<bool> BlockedByAsync(DbScopes scopes,int holder)
    {
        var started=Stopwatch.GetTimestamp();
        while(Stopwatch.GetElapsedTime(started)<TimeSpan.FromSeconds(5))
        {
            await using (var scope=await scopes.PlatformAsync(Ct))
            await using (var query=new NpgsqlCommand("select exists(select 1 from pg_stat_activity s where @holder=any(pg_blocking_pids(s.pid)))",scope.Connection,scope.Transaction))
            {
                query.Parameters.AddWithValue("holder",holder);
                if ((bool)(await query.ExecuteScalarAsync(Ct))!) return true;
            }
            await Task.Delay(TimeSpan.FromMilliseconds(10),Ct);
        }
        return false;
    }
}
