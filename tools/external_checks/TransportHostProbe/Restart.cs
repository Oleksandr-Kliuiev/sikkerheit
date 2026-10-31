using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.TransportHostQualification;

internal static partial class Driver
{
    private static async Task RestartAsync(ProbeConfig config,string output,string mode,Api api,DbScopes scopes,JobRunner runner,CancellationToken ct)
    {
        var checkpoint=Path.Combine(config.WorkDirectory,"restart-case.json");
        if(mode=="prepare-restart")
        {
            await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"restart",ct);
            var item=await CreateAsync(api,config,ct);
            await File.WriteAllTextAsync(checkpoint,JsonSerializer.Serialize(item,ApiJson.Options),ct);
            await api.PostAsync(item.Path+"/managed-runs",new { id=item.Run,scopeId=item.Scope,scopeRevision=1 },"ExternalRun",ct);
            var work=runner.RunOnceAsync(ct);
            using var until=CancellationTokenSource.CreateLinkedTokenSource(ct);until.CancelAfter(TimeSpan.FromSeconds(20));
            ExternalExecutionRecord record;
            while(true)
            {
                await using var db=await scopes.OrganizationAsync(item.Org,until.Token);
                record=(await ExternalExecutionData.FindAsync(db,item.Run,until.Token))!;
                if(record.TcpConnections>0 && record.TransferBytes>0) break;
                await Task.Delay(10,until.Token);
            }
            await File.WriteAllTextAsync(Path.Combine(output,"ready.json"),JsonSerializer.Serialize(new
            { processId=Environment.ProcessId,item.Org,item.Scope,item.Run,record.TcpConnections,record.TransferBytes,record.Normalizations,
                record.StartedAt,record.DeadlineAt },ApiJson.Options),ct);
            await work;throw new ProbeFailure("host_was_not_killed_during_active_scanner");
        }
        var restored=JsonSerializer.Deserialize<Item>(await File.ReadAllTextAsync(checkpoint,ct),ApiJson.Options)!;
        ExternalExecutionRecord before;
        await using(var db=await scopes.OrganizationAsync(restored.Org,ct))
        { before=(await ExternalExecutionData.FindAsync(db,restored.Run,ct))!; }
        Api.Require(before.State=="running" && before.TcpConnections>0 && before.TransferBytes>0
            && before.DeadlineAt>DateTimeOffset.UtcNow.AddSeconds(10),"active_restart_checkpoint_required");
        await using(var db=await scopes.PlatformAsync(ct))
        {
            await using var due=new NpgsqlCommand("update job set lease_until=@now where organization_id=@org and input_id=@run and type='external_dns' and state='running'",db.Connection,db.Transaction);
            due.Parameters.AddWithValue("now",DateTimeOffset.UtcNow);due.Parameters.AddWithValue("org",restored.Org);due.Parameters.AddWithValue("run",restored.Run.ToString("D"));
            Api.Require(await due.ExecuteNonQueryAsync(ct)==1,"restart_lease_not_due");await db.CommitAsync(ct);
        }
        await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"success",ct);
        Api.Require(await runner.RunOnceAsync(ct),"restart_job_not_claimed");
        var run=await api.GetAsync(restored.RunPath,"ExternalRun",ct);
        Api.Require(run.GetProperty("state").GetString() is "completed" or "partial"
            && run.GetProperty("sourceKind").GetString()=="managed_runner","restart_receipt_missing");
        ExternalExecutionRecord after;
        await using(var db=await scopes.OrganizationAsync(restored.Org,ct))
        { after=(await ExternalExecutionData.FindAsync(db,restored.Run,ct))!; }
        Api.Require(before.DeadlineAt==after.DeadlineAt && before.StartedAt==after.StartedAt
            && after.TcpConnections>before.TcpConnections && after.TransferBytes>before.TransferBytes
            && after.Normalizations==before.Normalizations+1,"restart_replenished_or_lost_reservations");
        Api.Require(!Directory.EnumerateFileSystemEntries(config.BrokerDirectory).Any(p=>Path.GetFileName(p)!=".gate"),"restart_socket_or_journal_remaining");
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        { passed=true,actualHostSigkillRecovered=true,deadlinePreserved=true,before,after,
            beforeReservations=new { before.TcpConnections,before.TransferBytes },afterReservations=new { after.TcpConnections,after.TransferBytes } },ApiJson.Options),ct);
        Console.WriteLine("{\"passed\":true,\"restart\":true}");
    }
}
