using System.Diagnostics;
using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.TransportHostQualification;

internal static partial class Driver
{
    private sealed record LoadTiming(bool Claimed,DateTimeOffset StartedAt,DateTimeOffset FinishedAt,long StartedTick,long FinishedTick);

    internal static async Task LoadAsync(ProbeConfig config,string output,Api api,DbScopes scopes,JobRunner runner,
        IJobHandler handler,CancellationToken ct)
    {
        using var work=CancellationTokenSource.CreateLinkedTokenSource(ct);var tasks=new List<Task>();
        try { await LoadCoreAsync(config,output,api,scopes,runner,handler,tasks,work.Token); }
        finally
        {
            await work.CancelAsync();
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(15)); }
            catch(Exception) { if(tasks.Any(t=>!t.IsCompleted)) throw new ProbeFailure("capacity_worker_cleanup_unconfirmed"); }
        }
    }

    private static async Task LoadCoreAsync(ProbeConfig config,string output,Api api,DbScopes scopes,JobRunner runner,
        IJobHandler handler,List<Task> tasks,CancellationToken ct)
    {
        Api.Require(config.Adapter=="testssl" && handler is ExternalDnsJob,"real_tls_capacity_handler_required");
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"slow_success",ct);
        var first=await CreateAsync(api,config,ct);var second=await CreateAsync(api,config,ct);
        Api.Require(first.Org!=second.Org,"separate_load_organizations_required");
        foreach(var item in new[] { first,second }) await QueueLoadAsync(api,item,ct);
        var firstWork=TrackLoadAsync(runner,ct);var secondWork=TrackLoadAsync(runner,ct);
        tasks.Add(firstWork);tasks.Add(secondWork);
        await WaitForTwoLoadConnectionsAsync(scopes,first,second,firstWork,secondWork,ct);
        var third=await CreateAsync(api,config,ct);await QueueLoadAsync(api,third,ct);
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"load-cases.json"),
            JsonSerializer.Serialize(new { first,second,third },ApiJson.Options),ct);
        Api.Require(!firstWork.IsCompleted && !secondWork.IsCompleted,"load_slots_not_concurrently_occupied");
        var lease=await ManualLoadClaimAsync(scopes,third,ct);
        var busyStartedAt=DateTimeOffset.UtcNow;var busyClock=Stopwatch.StartNew();var deferred=false;
        try { await handler.ExecuteAsync(lease,ct).WaitAsync(TimeSpan.FromSeconds(15),ct); }
        catch(JobDeferredException error) when(error.JobId==lease.JobId && error.Token==lease.Token) { deferred=true; }
        Api.Require(deferred,"busy_capacity_did_not_defer");
        var queued=await LoadExecutionAsync(scopes,third,ct);
        Api.Require(queued.State=="queued" && queued.StartedAt is null && queued.DeadlineAt is null && queued.FinishedAt is null
            && queued.Normalizations==0 && queued.DnsRequests==0 && queued.PolicyRequests==0
            && queued.TcpConnections==0 && queued.TransferBytes==0,"busy_capacity_started_or_charged_execution");
        var queuedJob=await LoadJobAsync(scopes,third,ct);
        Api.Require(queuedJob.State=="queued" && queuedJob.Attempts==0 && queuedJob.LeaseUntil is null && queuedJob.LeaseOwner is null,
            "busy_capacity_did_not_restore_fresh_queue");
        await using(var db=await scopes.OrganizationAsync(third.Org,ct))
        {
            await using var budget=new NpgsqlCommand("select coalesce(sum(used) filter(where operation<>'start'),0)::bigint=0 and coalesce(sum(used) filter(where operation='start'),0)::bigint=1 from external_budget where organization_id=@org",db.Connection,db.Transaction);
            budget.Parameters.AddWithValue("org",third.Org);
            Api.Require(await budget.ExecuteScalarAsync(ct) is true,"busy_capacity_consumed_operation_budget_or_changed_start");
        }
        var queuedRun=await api.GetAsync(third.RunPath,"ExternalRun",ct);
        Api.Require(queuedRun.GetProperty("state").GetString()=="queued" && queuedRun.GetProperty("sourceKind").ValueKind==JsonValueKind.Null,
            "busy_capacity_has_terminal_or_managed_provenance");
        var busy=new { manualClaimBypassesOnlyHostJobClaims=true,deferred,busyStartedAt,elapsedSeconds=busyClock.Elapsed.TotalSeconds,
            queued,queuedJob,organizationOperationBudgetUsed=0,organizationStartQuotaUsed=1,normalizations=queued.Normalizations,tcpConnections=queued.TcpConnections,transferBytes=queued.TransferBytes };
        await File.WriteAllTextAsync(Path.Combine(output,"load-busy.json"),JsonSerializer.Serialize(busy,ApiJson.Options),ct);
        var timings=await Task.WhenAll(firstWork,secondWork).WaitAsync(TimeSpan.FromSeconds(100),ct);
        Api.Require(timings.All(t=>t.Claimed),"two_load_jobs_not_claimed");
        var completed=new[] { await CompletedLoadAsync(api,scopes,first,ct),await CompletedLoadAsync(api,scopes,second,ct) };
        var persistedOverlap=(completed.Min(e=>e.FinishedAt!.Value)-completed.Max(e=>e.StartedAt!.Value)).TotalSeconds;
        var monotonicOverlap=Stopwatch.GetElapsedTime(timings.Max(t=>t.StartedTick),timings.Min(t=>t.FinishedTick)).TotalSeconds;
        Api.Require(persistedOverlap>=30 && monotonicOverlap>=30,"two_tls_executions_did_not_overlap_thirty_seconds");
        for(var i=0;i<completed.Length;i++)
        {
            Api.Require((completed[i].FinishedAt-completed[i].StartedAt)!.Value.TotalSeconds>=40
                && Stopwatch.GetElapsedTime(timings[i].StartedTick,timings[i].FinishedTick).TotalSeconds>=40,
                "tls_load_execution_shorter_than_forty_seconds");
        }
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"success",ct);
        Api.Require(await runner.RunOnceAsync(ct).WaitAsync(TimeSpan.FromSeconds(100),ct),"deferred_load_job_not_reclaimed");
        var retried=await CompletedLoadAsync(api,scopes,third,ct);var retriedJob=await LoadJobAsync(scopes,third,ct);
        Api.Require(retriedJob.State=="succeeded" && retriedJob.Attempts==1 && retried.Normalizations==1,
            "deferred_capacity_retry_lost_job_or_spent_attempt");
        Api.Require(retried.StartedAt>=completed.Max(e=>e.FinishedAt),"deferred_job_started_before_capacity_release");
        Api.Require(!Directory.EnumerateFileSystemEntries(config.BrokerDirectory).Any(p=>Path.GetFileName(p)!=".gate"),
            "load_capability_socket_or_journal_remaining");
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        {
            passed=true,qualificationOnly=true,adapter="testssl",network="synthetic_loopback_standin",realClock=true,
            concurrentTlsJobs=2,minimumExecutionSeconds=40,minimumOverlapSeconds=30,persistedOverlapSeconds=persistedOverlap,
            monotonicOverlapSeconds=monotonicOverlap,timings,
            executions=completed.Select(e=>new { e.RunId,e.State,e.StartedAt,e.FinishedAt,e.DeadlineAt,e.Normalizations,e.TcpConnections,e.TransferBytes }),
            busy,retried=new { retried.RunId,retried.State,retried.StartedAt,retried.FinishedAt,retried.DeadlineAt,retried.Normalizations,
                retried.TcpConnections,retried.TransferBytes,job=retriedJob },
        },ApiJson.Options),ct);
        Console.WriteLine("{\"passed\":true,\"capacity\":2,\"busyDeferred\":true,\"reclaimed\":true}");
    }

    private static Task<JsonElement> QueueLoadAsync(Api api,Item item,CancellationToken ct)=>
        api.PostAsync(item.Path+"/managed-runs",new { id=item.Run,scopeId=item.Scope,scopeRevision=1 },"ExternalRun",ct);

    private static async Task<LoadTiming> TrackLoadAsync(JobRunner runner,CancellationToken ct)
    {
        var start=DateTimeOffset.UtcNow;var tick=Stopwatch.GetTimestamp();var claimed=await runner.RunOnceAsync(ct);
        return new(claimed,start,DateTimeOffset.UtcNow,tick,Stopwatch.GetTimestamp());
    }

    private static async Task WaitForTwoLoadConnectionsAsync(DbScopes scopes,Item first,Item second,
        Task<LoadTiming> firstWork,Task<LoadTiming> secondWork,CancellationToken ct)
    {
        using var until=CancellationTokenSource.CreateLinkedTokenSource(ct);until.CancelAfter(TimeSpan.FromSeconds(25));
        while(true)
        {
            Api.Require(!firstWork.IsCompleted && !secondWork.IsCompleted,"load_job_ended_before_parallel_connection");
            var a=await LoadExecutionAsync(scopes,first,until.Token);var b=await LoadExecutionAsync(scopes,second,until.Token);
            if(a.State=="running" && b.State=="running" && a.TcpConnections>0 && b.TcpConnections>0) return;
            await Task.Delay(20,until.Token);
        }
    }

    private static async Task<ExternalExecutionRecord> LoadExecutionAsync(DbScopes scopes,Item item,CancellationToken ct)
    {
        await using var db=await scopes.OrganizationAsync(item.Org,ct);
        return await ExternalExecutionData.FindAsync(db,item.Run,ct) ?? throw new ProbeFailure("load_execution_missing");
    }

    private static async Task<ExternalExecutionRecord> CompletedLoadAsync(Api api,DbScopes scopes,Item item,CancellationToken ct)
    {
        var run=await api.GetAsync(item.RunPath,"ExternalRun",ct);var record=await LoadExecutionAsync(scopes,item,ct);
        Api.Require(run.GetProperty("state").GetString()=="completed" && run.GetProperty("sourceKind").GetString()=="managed_runner"
            && record.State=="completed" && record.StartedAt is not null && record.FinishedAt is not null && record.DeadlineAt is not null
            && record.FinishedAt<=record.DeadlineAt && Math.Abs((record.DeadlineAt-record.StartedAt)!.Value.TotalSeconds-90)<.002
            && record.Normalizations==1 && record.TcpConnections>0 && record.TransferBytes>0,"load_managed_completion_or_deadline_invalid");
        return record;
    }

    private sealed record LoadJobState(string State,int Attempts,DateTimeOffset? LeaseUntil,string? LeaseOwner);
    private static async Task<LoadJobState> LoadJobAsync(DbScopes scopes,Item item,CancellationToken ct)
    {
        await using var db=await scopes.OrganizationAsync(item.Org,ct);
        await using var command=new NpgsqlCommand("select state,attempts,lease_until,lease_owner from job where organization_id=@org and type='external_dns' and input_id=@run",db.Connection,db.Transaction);
        command.Parameters.AddWithValue("org",item.Org);command.Parameters.AddWithValue("run",item.Run.ToString("D"));
        await using var reader=await command.ExecuteReaderAsync(ct);Api.Require(await reader.ReadAsync(ct),"load_job_missing");
        return new(reader.GetString(0),reader.GetInt32(1),reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2),reader.IsDBNull(3) ? null : reader.GetString(3));
    }

    private static async Task<JobLease> ManualLoadClaimAsync(DbScopes scopes,Item item,CancellationToken ct)
    {
        await using var db=await scopes.PlatformAsync(ct);
        await using var command=new NpgsqlCommand("""
            update job set state='running',lease_token=lease_token+1,lease_until=@until,lease_owner='native-capacity-probe',attempts=attempts+1
            where organization_id=@org and type='external_dns' and input_id=@run and state='queued'
            returning id,lease_token,attempts,created_at
            """,db.Connection,db.Transaction);
        command.Parameters.AddWithValue("until",DateTimeOffset.UtcNow+JobRunner.Lease);
        command.Parameters.AddWithValue("org",item.Org);command.Parameters.AddWithValue("run",item.Run.ToString("D"));
        JobLease lease;
        await using(var reader=await command.ExecuteReaderAsync(ct))
        {
            Api.Require(await reader.ReadAsync(ct),"fresh_load_job_claim_missing");
            lease=new(reader.GetGuid(0),reader.GetInt64(1),"external_dns",item.Org,item.Run.ToString("D"),null,
                reader.GetInt32(2),reader.GetFieldValue<DateTimeOffset>(3));
        }
        await db.CommitAsync(ct);return lease;
    }
}
