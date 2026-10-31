using System.Net;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.TransportHostQualification;

internal static class Entry
{
    [DllImport("libc")] private static extern uint geteuid();
    public static async Task<int> Main(string[] args)
    {
        if(!OperatingSystem.IsLinux() || args.Length!=3 || args[0] is not ("migrate" or "run" or "prepare-restart" or "resume" or "owner-tests" or "load" or "prepare-slots" or "after-slots" or "expired")) return 2;
        using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(5));
        try
        {
            PrivateMaterial.CheckFile(args[1]);var config=JsonSerializer.Deserialize<ProbeConfig>(await File.ReadAllTextAsync(args[1],timeout.Token),ApiJson.Options)!;
            if(args[0]=="migrate")
            {
                if(geteuid()!=0 || config.OwnerConnectionString is null) throw new InvalidOperationException("maintenance_identity_required");
                await new SchemaMigrator(NullLogger<SchemaMigrator>.Instance).MigrateAsync(config.OwnerConnectionString,"sikkerheit_app",timeout.Token);
                Console.WriteLine("{\"migrationPassed\":true}");return 0;
            }
            if(geteuid()!=60051 || config.OwnerConnectionString is not null) throw new InvalidOperationException("host_identity_required");
            Directory.CreateDirectory(args[2]);
            if(args[0]=="owner-tests") await OwnershipTests.RunAsync(config.BrokerDirectory,args[2],timeout.Token);
            else await Driver.RunAsync(config,args[2],args[0],timeout.Token);
            return 0;
        }
        catch(Exception error)
        { Console.Error.WriteLine("transport_host_probe_failed:"+(error is ProbeFailure ? error.Message : error.GetType().Name));return 1; }
    }
}

internal sealed record ProbeConfig(string AppConnectionString,string? OwnerConnectionString,string SocketPath,string KeyFile,
    string ImageId,string WorkDirectory,string BrokerDirectory,int FixturePort,string Adapter="ssh-audit");
internal sealed class ProbeFailure(string reason) : Exception(reason);

internal sealed class Api(HttpClient client) : IDisposable
{
    private string? csrf;
    private static readonly ContractSchemas Schemas=new();
    internal static void Require(bool condition,string reason) { if(!condition) throw new ProbeFailure(reason); }
    internal async Task LoginAsync(CancellationToken ct)
    {
        using var response=await client.PostAsJsonAsync("/auth/dev/login",new { entraUserId=Guid.NewGuid(),displayName="Transport synthetic",roles=new[] { "Admin" } },ct);
        Require(response.StatusCode==HttpStatusCode.OK,"login_failed");
        csrf=(await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("csrfToken").GetString();
    }
    internal async Task<JsonElement> SendAsync(HttpMethod method,string path,object? body,string schema,CancellationToken ct)
    {
        using var request=new HttpRequestMessage(method,path);
        if(body is not null) request.Content=JsonContent.Create(body,options:ApiJson.Options);
        if(csrf is not null) request.Headers.Add("X-CSRF-Token",csrf);
        using var response=await client.SendAsync(request,ct);
        Require(response.StatusCode==(method==HttpMethod.Post && (path.EndsWith("/assets",StringComparison.Ordinal)
            || path.EndsWith("/profiles",StringComparison.Ordinal) || path.EndsWith("/scopes",StringComparison.Ordinal)
            || path.EndsWith("/managed-runs",StringComparison.Ordinal) || path=="/api/v1/organizations") ? HttpStatusCode.Created : HttpStatusCode.OK),
            "http_"+(int)response.StatusCode+"_"+schema);
        var value=await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        Require(Schemas.ValidateComponent(schema,value).Count==0,"schema_"+schema);return value;
    }
    internal Task<JsonElement> PostAsync(string path,object? body,string schema,CancellationToken ct)=>SendAsync(HttpMethod.Post,path,body,schema,ct);
    internal Task<JsonElement> GetAsync(string path,string schema,CancellationToken ct)=>SendAsync(HttpMethod.Get,path,null,schema,ct);
    public void Dispose()=>client.Dispose();
}

internal static partial class Driver
{
    internal static async Task RunAsync(ProbeConfig config,string output,string mode,CancellationToken ct)
    {
        Environment.SetEnvironmentVariable("ASPNETCORE_TEST_CONTENTROOT_SIKKERHEIT_HOST",AppContext.BaseDirectory);
        await using var factory=new Factory(config);using var cert=Factory.Certificate();factory.Listen(cert);
        using var api=new Api(factory.Client(cert));await api.LoginAsync(ct);
        Api.Require(factory.Services.GetRequiredService<IExternalTransportSessionFactory>() is ExternalTransportSessionFactory,"real_transport_factory_required");
        Api.Require(factory.Services.GetRequiredService<TimeProvider>()==TimeProvider.System,"real_clock_required");
        var scopes=factory.Services.GetRequiredService<DbScopes>();var runner=factory.Services.GetRequiredService<JobRunner>();
        await using(var db=await scopes.PlatformAsync(ct))
        {
            await using var roles=new NpgsqlCommand("select not rolsuper and not rolbypassrls from pg_roles where rolname=current_user",db.Connection,db.Transaction);
            Api.Require(await roles.ExecuteScalarAsync(ct) is true,"restricted_app_role_required");
        }
        if(mode=="load")
        {
            await LoadAsync(config,output,api,scopes,runner,factory.Services.GetServices<IJobHandler>().Single(h=>h.Type==ExternalManagedRuns.JobType),ct);return;
        }
        if(mode is "prepare-slots" or "after-slots") { await SlotsRestartAsync(config,output,mode,api,scopes,runner,ct);return; }
        if(mode=="expired") { await ExpiredAsync(config,output,api,scopes,runner,ct);return; }
        if(mode!="run") { await RestartAsync(config,output,mode,api,scopes,runner,ct);return; }
        var cases=new List<object>();
        foreach(var action in new[] { "success","cancel","revoke","lease" })
        {
            await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),action,ct);
            var item=await CreateAsync(api,config,ct);
            await api.PostAsync(item.Path+"/managed-runs",new { id=item.Run,scopeId=item.Scope,scopeRevision=1 },"ExternalRun",ct);
            var work=runner.RunOnceAsync(ct);
            if(action!="success")
            {
                using var until=CancellationTokenSource.CreateLinkedTokenSource(ct);until.CancelAfter(TimeSpan.FromSeconds(20));
                while(true)
                {
                    await using var db=await scopes.OrganizationAsync(item.Org,until.Token);
                    if((await ExternalExecutionData.FindAsync(db,item.Run,until.Token)) is { TcpConnections:>0 }) break;
                    await Task.Delay(20,until.Token);
                }
                if(action=="lease")
                {
                    await using var db=await scopes.PlatformAsync(ct);
                    await using var fence=new NpgsqlCommand("update job set lease_token=lease_token+1,lease_until=@now where organization_id=@org and input_id=@run and type='external_dns'",db.Connection,db.Transaction);
                    fence.Parameters.AddWithValue("now",DateTimeOffset.UtcNow);fence.Parameters.AddWithValue("org",item.Org);fence.Parameters.AddWithValue("run",item.Run.ToString("D"));
                    Api.Require(await fence.ExecuteNonQueryAsync(ct)==1,"fence_failed");await db.CommitAsync(ct);
                }
                else await api.PostAsync(action=="cancel" ? item.RunPath+"/cancel" : item.Path+$"/scopes/{item.Scope}/revisions/1/revoke",
                    null,action=="cancel" ? "ExternalExecution" : "ExternalScope",ct);
            }
            Api.Require(await work.WaitAsync(TimeSpan.FromSeconds(100),ct),"job_not_claimed");
            var run=await api.GetAsync(item.RunPath,"ExternalRun",ct);
            await using var observed=await scopes.OrganizationAsync(item.Org,ct);
            var execution=(await ExternalExecutionData.FindAsync(observed,item.Run,ct))!;
            Api.Require(execution.TcpConnections>0,"actual_connection_required");
            var state=run.GetProperty("state").GetString();
            Api.Require(action=="success" ? state is "completed" or "partial" : action=="lease" ? state=="running" : state=="cancelled","state_"+action+"_"+state);
            Api.Require(action=="success" ? run.GetProperty("sourceKind").GetString()=="managed_runner"
                : run.GetProperty("sourceKind").ValueKind==JsonValueKind.Null,"provenance_"+action);
            await using var evidence=new NpgsqlCommand("select manifest::text,report::text from external_execution e join external_run r on (r.organization_id,r.id)=(e.organization_id,e.run_id) where e.run_id=@run",observed.Connection,observed.Transaction);
            evidence.Parameters.AddWithValue("run",item.Run);await using var reader=await evidence.ExecuteReaderAsync(ct);Api.Require(await reader.ReadAsync(ct),"execution_missing");
            if(action=="success")
            {
                Api.Require(!reader.IsDBNull(0) && !reader.IsDBNull(1),"authenticated_evidence_missing");
                await File.WriteAllTextAsync(Path.Combine(output,"actual-managed-manifest.json"),reader.GetString(0),ct);
                await File.WriteAllTextAsync(Path.Combine(output,"actual-managed-report.json"),reader.GetString(1),ct);
            }
            else Api.Require(reader.IsDBNull(0) && reader.IsDBNull(1),"late_evidence_saved");
            cases.Add(new { action,state,execution.TcpConnections,execution.TransferBytes,execution.DeadlineAt });
            if(action=="lease")
            {
                await File.WriteAllTextAsync(Path.Combine(config.WorkDirectory,"fixture-action.txt"),"success",ct);
                Api.Require(await runner.RunOnceAsync(ct),"fenced_job_not_reclaimed");
                await using var refreshed=await scopes.OrganizationAsync(item.Org,ct);
                var after=(await ExternalExecutionData.FindAsync(refreshed,item.Run,ct))!;
                Api.Require(after.State is "completed" or "partial" && after.DeadlineAt==execution.DeadlineAt
                    && after.StartedAt==execution.StartedAt && after.TcpConnections>execution.TcpConnections
                    && after.TransferBytes>=execution.TransferBytes && after.Normalizations==execution.Normalizations+1,
                    "reclaim_reset_deadline_or_counters");
            }
            await File.WriteAllTextAsync(Path.Combine(output,"progress.json"),JsonSerializer.Serialize(new { completed=cases },ApiJson.Options),ct);
        }
        Api.Require(!Directory.EnumerateFileSystemEntries(config.BrokerDirectory).Any(p=>Path.GetFileName(p)!=".gate"),"capability_socket_remaining");
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        { passed=true,network="synthetic_loopback_standin",realHostJobDbAuthority=true,realTransportSession=true,cases },ApiJson.Options),ct);
        Console.WriteLine("{\"passed\":true,\"cases\":4}");
    }

    private sealed record Item(Guid Org,Guid Scope,Guid Run)
    { internal string Path=>$"/api/v1/organizations/{Org}/external-checks";internal string RunPath=>Path+$"/runs/{Run}"; }
    private static async Task<Item> CreateAsync(Api api,ProbeConfig config,CancellationToken ct)
    {
        var org=await api.PostAsync("/api/v1/organizations",new { name="Transport synthetic",timezone="Europe/Oslo",reportLanguage="en" },"Organization",ct);
        var id=org.GetProperty("id").GetGuid();var path=$"/api/v1/organizations/{id}/external-checks";
        var asset=await api.PostAsync(path+"/assets",new { idempotencyKey=Guid.NewGuid(),target=new
            { kind="service",host=Factory.Host(config.Adapter),service=Factory.Service(config.Adapter),port=config.FixturePort } },"ExternalAsset",ct);
        var profile=await api.PostAsync(path+"/profiles",new { idempotencyKey=Guid.NewGuid(),adapter=config.Adapter,
            toolVersion=Factory.Version(config.Adapter),toolSha256=Factory.Tool(config.Adapter),rulesRevision=Factory.Rules(config),
            checks=Factory.Checks(config.Adapter) },"ExternalProfile",ct);
        var scope=await api.PostAsync(path+"/scopes",new { idempotencyKey=Guid.NewGuid(),assetId=asset.GetProperty("id").GetGuid(),assetRevision=1,
            profileId=profile.GetProperty("id").GetGuid(),profileRevision=1,authorizedFrom=UtcTimeConverter.Format(DateTimeOffset.UtcNow.AddSeconds(-1)),
            expiresAt=UtcTimeConverter.Format(DateTimeOffset.UtcNow.AddHours(1)),authorityReference="OWNED-NATIVE-LOOPBACK-FIXTURE" },"ExternalScope",ct);
        return new(id,scope.GetProperty("id").GetGuid(),Guid.NewGuid());
    }
}
