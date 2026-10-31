using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Opt-in backend pressure in the existing fleet DB. No scanner, socket, public DNS or device-to-asset mapping.</summary>
internal sealed class FleetExternalCapacity : IAsyncDisposable
{
    private readonly ApiFactory factory;
    private readonly FleetProcessMemory memory=new();
    private readonly FleetExternalIoDenied deniedIo=new();
    private readonly SemaphoreSlim slots=new(2,2);
    private readonly TaskCompletionSource twoStarted=new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource release=new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly ConcurrentDictionary<Guid,int> activeOrganizations=new();
    private readonly ConcurrentBag<double> durations=[];
    private readonly List<(Guid Org,Guid Run)> runs=[];
    private readonly List<Guid> organizations=[];
    private readonly Stopwatch elapsed=Stopwatch.StartNew();
    private int active,peak,completed,queuedPeak;private bool deferredProof;
    private DbScopes Scopes=>factory.Services.GetRequiredService<DbScopes>();
    private JobRunner Runner=>factory.Services.GetRequiredService<JobRunner>();
    private ExternalManagedRegistry Registry=>factory.Services.GetRequiredService<ExternalManagedRegistry>();
    internal ExternalDnsApproval[] Approvals { get; }=FleetExternalEvidence.Approvals();
    private FleetExternalCapacity(ApiFactory factory)=>this.factory=factory;

    internal static FleetExternalCapacity? Configure(ApiFactory factory,bool network)
    {
        if(Environment.GetEnvironmentVariable("SIKKERHEIT_FLEET_EXTERNAL_PROFILE")!="1") return null;
        Assert.True(network,"External backend capacity requires the existing loopback HTTPS fleet profile");
        var self=new FleetExternalCapacity(factory);
        foreach(var (key,value) in new Dictionary<string,string?>
        {
            ["Enabled"]="true",["RunnerId"]="synthetic-fleet",["SocketPath"]="/tmp/fleet-unused.sock",
            ["AuthenticationKeyFile"]="/tmp/fleet-unused.key",["TransportSocketPath"]="/tmp/fleet-unused.sock",
            ["TransportBrokerDirectory"]="/tmp/fleet-unused-brokers",["TransportSlots"]="2",
        }) factory.Settings["ExternalChecks:Managed:"+key]=value;
        for(var i=0;i<self.Approvals.Length;i++)
        {
            var approval=self.Approvals[i];var prefix=$"ExternalChecks:Managed:Profiles:{i}:";
            foreach(var (key,value) in new Dictionary<string,string?> { ["Adapter"]=approval.Adapter,["RunnerId"]=approval.RunnerId,
                ["ImageId"]=approval.ImageId,["ToolVersion"]=approval.ToolVersion,["ToolSha256"]=approval.ToolSha256,["RulesRevision"]=approval.RulesRevision })
                factory.Settings[prefix+key]=value;
            for(var j=0;j<approval.Checks.Count;j++) factory.Settings[prefix+$"Checks:{j}"]=approval.Checks[j];
        }
        factory.ConfigureExtraServices=services=>
        {
            self.deniedIo.Register(services);
            foreach(var descriptor in services.Where(d=>d.ServiceType==typeof(IJobHandler) && d.ImplementationType==typeof(ExternalDnsJob)).ToList())
                services.Remove(descriptor);
            services.AddSingleton<IJobHandler>(new SyntheticHandler(self));
        };
        return self;
    }

    internal async Task PrepareAsync(StaffClient admin,IReadOnlyList<Guid> groups,CancellationToken ct)
    {
        Assert.Equal(40,groups.Count);organizations.AddRange(groups);
        // Finish onboarding policy jobs before the deterministic two-running/third-busy checkpoint.
        while(await Runner.RunOnceAsync(ct)) { }
        foreach(var org in groups)
        {
            // Fixture seeding uses a distinct synthetic actor per organization (19 external writes each).
            // The real monotonic staff/organization/instance request limits remain unchanged.
            admin=await StaffClient.SignInAsync(factory,"Admin");
            var path=$"/api/v1/organizations/{org}/external-checks";
            var domain=await AssetAsync("domain","fleet.example.invalid",null,null);
            var https=await AssetAsync("service","https.fleet.example.invalid","https",443);
            var ssh=await AssetAsync("service","ssh.fleet.example.invalid","ssh",22);
            foreach(var approval in Approvals)
            {
                var profile=await admin.PostAsync(path+"/profiles",new { idempotencyKey=Guid.NewGuid(),adapter=approval.Adapter,
                    toolVersion=approval.ToolVersion,toolSha256=approval.ToolSha256,rulesRevision=approval.RulesRevision,checks=approval.Checks },"ExternalProfile");
                Assert.Equal(HttpStatusCode.Created,profile.Status);
                var scope=await admin.PostAsync(path+"/scopes",new { idempotencyKey=Guid.NewGuid(),
                    assetId=approval.Adapter=="checkdmarc" ? domain : approval.Adapter=="ssh-audit" ? ssh : https,assetRevision=1,
                    profileId=profile.Body.GetProperty("id").GetGuid(),profileRevision=1,authorizedFrom=FakeAgent.Time(factory.Clock.GetUtcNow().AddSeconds(-1)),
                    expiresAt=FakeAgent.Time(factory.Clock.GetUtcNow().AddHours(1)),authorityReference="SYNTHETIC-BACKEND-CAPACITY-NO-NETWORK" },"ExternalScope");
                Assert.Equal(HttpStatusCode.Created,scope.Status);var id=Guid.NewGuid();
                var body=new { id,scopeId=scope.Body.GetProperty("id").GetGuid(),scopeRevision=1 };
                var queued=await admin.PostAsync(path+"/managed-runs",body,"ExternalRun");
                Assert.Equal(HttpStatusCode.Created,queued.Status);
                var repeated=await admin.PostAsync(path+"/managed-runs",body,"ExternalRun");
                Assert.Equal(HttpStatusCode.Created,repeated.Status);Assert.Equal(id,repeated.Body.GetProperty("id").GetGuid());
                runs.Add((org,id));
            }
            async Task<Guid> AssetAsync(string kind,string host,string? service,int? port)
            {
                var result=await admin.PostAsync(path+"/assets",new { idempotencyKey=Guid.NewGuid(),target=new { kind,host,service,port } },"ExternalAsset");
                Assert.Equal(HttpStatusCode.Created,result.Status);return result.Body.GetProperty("id").GetGuid();
            }
        }
        Assert.Equal(160,runs.Count);
        await using(var pending=await Scopes.ReadAllAsync(ct))
        {
            await using var count=new NpgsqlCommand("select count(*) from job where type='external_dns' and state='queued'",pending.Connection,pending.Transaction);
            queuedPeak=checked((int)(long)(await count.ExecuteScalarAsync(ct))!);Assert.Equal(160,queuedPeak);
        }
        var first=Runner.RunOnceAsync(ct);var second=Runner.RunOnceAsync(ct);
        await twoStarted.Task.WaitAsync(TimeSpan.FromSeconds(20),ct);
        Assert.False(await Runner.RunOnceAsync(ct)); // The real DB claim gate rejects a third external worker.
        var busy=runs.First(item=>!activeOrganizations.ContainsKey(item.Org));var lease=await ManualClaimAsync(busy,ct);
        var handler=new SyntheticHandler(this);
        var error=await Assert.ThrowsAsync<JobDeferredException>(()=>handler.ExecuteAsync(lease,ct));
        Assert.Equal(lease.JobId,error.JobId);Assert.Equal(lease.Token,error.Token);
        await using(var db=await Scopes.OrganizationAsync(busy.Org,ct))
        {
            var execution=(await ExternalExecutionData.FindAsync(db,busy.Run,ct))!;
            Assert.Equal("queued",execution.State);Assert.Null(execution.StartedAt);Assert.Null(execution.DeadlineAt);
            Assert.Equal(0,execution.Normalizations);Assert.Equal(0,execution.TcpConnections);Assert.Equal(0,execution.TransferBytes);
            await using var command=new NpgsqlCommand("""
                select state,attempts,(select coalesce(sum(used),0)::bigint from external_budget where operation='start'),
                    (select coalesce(sum(used),0)::bigint from external_budget where operation<>'start')
                from job where organization_id=@org and id=@job
                """,db.Connection,db.Transaction);
            command.Parameters.AddWithValue("org",busy.Org);command.Parameters.AddWithValue("job",lease.JobId);
            await using var reader=await command.ExecuteReaderAsync(ct);Assert.True(await reader.ReadAsync(ct));Assert.Equal("queued",reader.GetString(0));Assert.Equal(0,reader.GetInt32(1));
            Assert.Equal(4,reader.GetInt64(2));Assert.Equal(0,reader.GetInt64(3)); // Queue admission charged four starts, busy added nothing.
        }
        deferredProof=true;release.TrySetResult();factory.Clock.Set(factory.Clock.GetUtcNow().AddSeconds(2));
        Assert.All(await Task.WhenAll(first,second),claimed=>Assert.True(claimed));
    }

    internal async Task DrainAsync(CancellationToken ct)
    {
        using var until=CancellationTokenSource.CreateLinkedTokenSource(ct);until.CancelAfter(TimeSpan.FromMinutes(2));
        async Task Worker()
        { while(Volatile.Read(ref completed)<runs.Count) { if(!await Runner.RunOnceAsync(until.Token)) await Task.Delay(5,until.Token); } }
        await Task.WhenAll(Worker(),Worker());
    }

    private sealed class SyntheticHandler(FleetExternalCapacity owner) : IJobHandler
    {
        public string Type=>ExternalManagedRuns.JobType;
        public async Task ExecuteAsync(JobLease lease,CancellationToken ct)
        {
            var org=lease.OrganizationId!.Value;var run=Guid.Parse(lease.InputId!);
            if(!await owner.slots.WaitAsync(0,ct))
            {
                await using var deferred=await owner.Scopes.OrganizationAsync(org,ct);
                await lease.DeferAsync(deferred,owner.factory.Clock.GetUtcNow(),TimeSpan.FromSeconds(1),ct);await deferred.CommitAsync(ct);
                throw new JobDeferredException(lease.JobId,lease.Token);
            }
            var at=Stopwatch.GetTimestamp();
            try
            {
                Assert.True(owner.activeOrganizations.TryAdd(org,1));var concurrent=Interlocked.Increment(ref owner.active);
                int before;
                do { before=Volatile.Read(ref owner.peak);if(before>=concurrent) break; }
                while(Interlocked.CompareExchange(ref owner.peak,concurrent,before)!=before);
                Assert.InRange(concurrent,1,2);
                await using(var start=await owner.Scopes.OrganizationAsync(org,ct))
                { await ExternalManagedRuns.BeginAsync(start,lease,run,owner.Registry,owner.factory.Clock,ct);await start.CommitAsync(ct); }
                if(!owner.release.Task.IsCompleted)
                { if(concurrent==2) owner.twoStarted.TrySetResult();await owner.release.Task.WaitAsync(ct); }
                await FleetExternalEvidence.CompleteAsync(owner.Scopes,lease,run,owner.Registry,owner.factory.Clock,ct);
                Interlocked.Increment(ref owner.completed);owner.durations.Add(Stopwatch.GetElapsedTime(at).TotalMilliseconds);
            }
            finally { owner.activeOrganizations.TryRemove(org,out _);Interlocked.Decrement(ref owner.active);owner.slots.Release(); }
        }
    }

    private async Task<JobLease> ManualClaimAsync((Guid Org,Guid Run) item,CancellationToken ct)
    {
        await using var db=await Scopes.PlatformAsync(ct);
        await using var command=new NpgsqlCommand("""
            update job set state='running',lease_token=lease_token+1,lease_until=@until,lease_owner='fleet-synthetic-bounds',attempts=attempts+1
            where organization_id=@org and type='external_dns' and input_id=@run and state='queued' returning id,lease_token,attempts
            """,db.Connection,db.Transaction);
        command.Parameters.AddWithValue("until",factory.Clock.GetUtcNow()+JobRunner.Lease);command.Parameters.AddWithValue("org",item.Org);command.Parameters.AddWithValue("run",item.Run.ToString("D"));
        JobLease lease;await using(var reader=await command.ExecuteReaderAsync(ct))
        { Assert.True(await reader.ReadAsync(ct));lease=new(reader.GetGuid(0),reader.GetInt64(1),"external_dns",item.Org,item.Run.ToString("D"),null,reader.GetInt32(2)); }
        await db.CommitAsync(ct);return lease;
    }

    internal async Task<object> ResultAsync(CancellationToken ct)
    {
        var counts=new List<object>();long assets=0,terminal=0;
        foreach(var org in organizations)
        {
            await using var db=await Scopes.OrganizationAsync(org,ct);
            await using var command=new NpgsqlCommand("""
                select (select count(*) from external_asset),
                       (select count(*) from external_run where state='completed' and source_kind='managed_runner'),
                       (select count(*) from external_asset where organization_id<>@org),
                       (select count(*) from external_execution where normalizations<>1),
                       (select count(*) from job where type='external_dns' and state<>'succeeded')
                """,db.Connection,db.Transaction);
            command.Parameters.AddWithValue("org",org);await using var reader=await command.ExecuteReaderAsync(ct);Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(3,reader.GetInt64(0));Assert.Equal(4,reader.GetInt64(1));Assert.Equal(0,reader.GetInt64(2));Assert.Equal(0,reader.GetInt64(3));Assert.Equal(0,reader.GetInt64(4));
            assets+=reader.GetInt64(0);terminal+=reader.GetInt64(1);counts.Add(new { organizationId=org,assets=3,runs=4 });
        }
        Assert.Equal(160,completed);Assert.Equal(2,peak);Assert.True(deferredProof);Assert.Equal(0,deniedIo.Calls);
        var timing=durations.Order().ToArray();
        return new { explicitAssets=assets,explicitAssetManifest=counts,managedJobs=terminal,replayedQueueRequests=160,completed,
            queuedPeak,remainingJobs=0,peakConcurrentExternalHandlers=peak,perOrganizationConcurrency=1,busyDeferredBeforeBegin=deferredProof,
            elapsedSeconds=elapsed.Elapsed.TotalSeconds,handlerP50Ms=timing[timing.Length/2],handlerP95Ms=timing[(int)(timing.Length*.95)],
            memory=memory.Snapshot(),externalIoBoundaryCalls=deniedIo.Calls,networkScans=0,deviceToAssetMapping=false,
            seeding=new { syntheticStaffActors=40,externalWritesPerActor=19,measuredAsBulkOperatorThroughput=false,requestLimitsUnmodified=true },
            qualification="real HTTP/PG queue/lease/budget/HMAC completion with synthetic handler and receipts; not native CLI/admission RPC capacity" };
    }
    public async ValueTask DisposeAsync() { release.TrySetResult();await memory.DisposeAsync();slots.Dispose(); }
}
