using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.TransportHostQualification;

internal static partial class Driver
{
    private static async Task SlotsRestartAsync(ProbeConfig config,string output,string mode,Api api,DbScopes scopes,JobRunner runner,CancellationToken ct)
    {
        var checkpoint=Path.Combine(config.WorkDirectory,"slot-recovery-cases.json");
        if(mode=="prepare-slots")
        {
            await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"slots_restart",ct);
            var items=new[] { await CreateAsync(api,config,ct),await CreateAsync(api,config,ct) };
            await File.WriteAllTextAsync(checkpoint,JsonSerializer.Serialize(items,ApiJson.Options),ct);
            foreach(var item in items) await QueueLoadAsync(api,item,ct);
            using var work=CancellationTokenSource.CreateLinkedTokenSource(ct);
            var jobs=new[] { runner.RunOnceAsync(work.Token),runner.RunOnceAsync(work.Token) };
            try
            {
                using var until=CancellationTokenSource.CreateLinkedTokenSource(ct);until.CancelAfter(TimeSpan.FromSeconds(25));
                while(true)
                {
                    var rows=await Task.WhenAll(items.Select(i=>LoadExecutionAsync(scopes,i,until.Token)));
                    if(rows.All(e=>e.TcpConnections>0 && e.TransferBytes>0))
                    {
                        await File.WriteAllTextAsync(Path.Combine(output,"ready.json"),JsonSerializer.Serialize(new
                        { processId=Environment.ProcessId,executions=rows.Select(e=>new { e.RunId,e.DeadlineAt,e.Normalizations,e.TcpConnections,e.TransferBytes }) },ApiJson.Options),ct);
                        break;
                    }
                    Api.Require(!jobs.Any(t=>t.IsCompleted),"two_scanners_not_active_before_runner_crash");
                    await Task.Delay(10,until.Token);
                }
                Api.Require((await Task.WhenAll(jobs).WaitAsync(TimeSpan.FromSeconds(30),ct)).All(v=>v),"runner_crash_jobs_not_claimed");
                foreach(var item in items)
                {
                    var run=await api.GetAsync(item.RunPath,"ExternalRun",ct);var row=await LoadExecutionAsync(scopes,item,ct);
                    Api.Require(run.GetProperty("state").GetString()=="failed" && run.GetProperty("sourceKind").ValueKind==JsonValueKind.Null
                        && row.State=="failed" && row.ReasonCode=="normalizer_failed","runner_crash_saved_a_result");
                }
                await File.WriteAllTextAsync(Path.Combine(output,"result.json"),"{\"passed\":true,\"runnerCrashJobsFailedWithoutEvidence\":2}",ct);
            }
            finally
            {
                await work.CancelAsync();
                try { await Task.WhenAll(jobs).WaitAsync(TimeSpan.FromSeconds(15)); }
                catch(Exception) { if(jobs.Any(t=>!t.IsCompleted)) throw new ProbeFailure("runner_crash_host_cleanup_unconfirmed"); }
            }
            return;
        }
        var old=JsonSerializer.Deserialize<Item[]>(await File.ReadAllTextAsync(checkpoint,ct),ApiJson.Options)!;
        foreach(var item in old)
        {
            var row=await LoadExecutionAsync(scopes,item,ct);Api.Require(row.State=="failed","runner_recovery_changed_failed_execution");
            await using var db=await scopes.OrganizationAsync(item.Org,ct);
            await using var receipt=new NpgsqlCommand("select r.report is null and e.manifest is null from external_run r join external_execution e on (r.organization_id,r.id)=(e.organization_id,e.run_id) where r.id=@run",db.Connection,db.Transaction);
            receipt.Parameters.AddWithValue("run",item.Run);Api.Require(await receipt.ExecuteScalarAsync(ct) is true,"late_runner_receipt_saved_after_restart");
        }
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"success",ct);
        var fresh=await CreateAsync(api,config,ct);await QueueLoadAsync(api,fresh,ct);Api.Require(await runner.RunOnceAsync(ct),"recovered_slot_did_not_run");
        var completed=await CompletedLoadAsync(api,scopes,fresh,ct);
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        { passed=true,previousFailedRunsUnchanged=old.Length,newRun=completed.RunId,completed.State,completed.TcpConnections,completed.TransferBytes },ApiJson.Options),ct);
    }

    private static async Task ExpiredAsync(ProbeConfig config,string output,Api api,DbScopes scopes,JobRunner runner,CancellationToken ct)
    {
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"expired_reclaim",ct);
        var item=await CreateAsync(api,config,ct);await QueueLoadAsync(api,item,ct);
        var work=runner.RunOnceAsync(ct);
        using(var until=CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            until.CancelAfter(TimeSpan.FromSeconds(20));
            while((await LoadExecutionAsync(scopes,item,until.Token)).TcpConnections==0) await Task.Delay(10,until.Token);
        }
        await using(var db=await scopes.PlatformAsync(ct))
        {
            await using var fence=new NpgsqlCommand("update job set lease_token=lease_token+1,lease_until=@now where organization_id=@org and input_id=@run and state='running'",db.Connection,db.Transaction);
            fence.Parameters.AddWithValue("now",DateTimeOffset.UtcNow);fence.Parameters.AddWithValue("org",item.Org);fence.Parameters.AddWithValue("run",item.Run.ToString("D"));
            Api.Require(await fence.ExecuteNonQueryAsync(ct)==1,"expired_reclaim_fence_failed");await db.CommitAsync(ct);
        }
        Api.Require(await work.WaitAsync(TimeSpan.FromSeconds(15),ct),"expired_original_not_claimed");
        var before=await LoadExecutionAsync(scopes,item,ct);var delay=before.DeadlineAt!.Value-DateTimeOffset.UtcNow+TimeSpan.FromMilliseconds(250);
        Api.Require(delay>TimeSpan.Zero && delay<TimeSpan.FromSeconds(91),"real_deadline_wait_required");
        await File.WriteAllTextAsync(Path.Combine(output,"waiting.json"),JsonSerializer.Serialize(new { waitingRealDeadline=true,before.DeadlineAt },ApiJson.Options),ct);
        await Task.Delay(delay,ct);Api.Require(await runner.RunOnceAsync(ct),"expired_job_not_reclaimed");
        var after=await LoadExecutionAsync(scopes,item,ct);
        Api.Require(after.State=="failed" && after.ReasonCode=="execution_deadline" && after.StartedAt==before.StartedAt
            && after.DeadlineAt==before.DeadlineAt && after.Normalizations==before.Normalizations
            && after.TcpConnections==before.TcpConnections && after.TransferBytes==before.TransferBytes,"expired_reclaim_refilled_deadline_or_effects");
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        { passed=true,realClock=true,waitSeconds=delay.TotalSeconds,before,after,beforeReservations=new { before.TcpConnections,before.TransferBytes },
            afterReservations=new { after.TcpConnections,after.TransferBytes } },ApiJson.Options),ct);
    }
}
