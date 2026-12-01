using System.Text;
using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

public sealed record ExternalManagedFixtureEvidence(byte[] Report,ExternalDnsAttestedOutput[] Outputs);

/// <summary>Owned database and public synthetic HMAC key. No socket/scanner/network or production approval is used.</summary>
public sealed class ExternalManagedFixture : IAsyncDisposable
{
    private readonly byte[] key=Enumerable.Range(0,32).Select(i=>(byte)i).ToArray();
    private readonly NpgsqlDataSource source;
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;
    public Guid Org { get; }=Guid.NewGuid();
    public Guid Asset { get; }=Guid.NewGuid();
    public Guid Profile { get; }=Guid.NewGuid();
    public Guid Scope { get; }=Guid.NewGuid();
    public Guid Run { get; }=Guid.NewGuid();
    public Guid Actor { get; }=Guid.NewGuid();
    public DbScopes Scopes { get; }
    public TestClock Clock { get; }=new();
    public ExternalDnsApproval Approval { get; }
    public ExternalManagedRegistry Registry=>new([Approval]);

    private ExternalManagedFixture(string connection,string adapter,IReadOnlyList<string>? checks=null)
    {
        source=NpgsqlDataSource.Create(connection); Scopes=new(source); Clock.Freeze(DateTimeOffset.Parse("2026-10-29T12:00:00Z"));
        Approval=new("synthetic-runner","sha256:"+new string('c',64),adapter switch { "ssh-audit"=>"3.9.0","testssl"=>"3.2.4+sikkerheit.1","nuclei"=>ExternalNucleiProfile.Version,_=>"6.0.4" },
            adapter=="nuclei" ? ExternalNucleiProfile.ToolSha256 : new string('a',64),
            adapter=="nuclei" ? ExternalNucleiProfile.RulesRevision : "sha256:"+new string('b',64),
            checks ?? (adapter switch { "ssh-audit"=>["ssh_algorithms"],"testssl"=>["tls_ciphers"],_=>["spf"] }))
            { Adapter=adapter };
    }

    public static async Task<ExternalManagedFixture> CreateAsync(PostgresFixture postgres,string adapter="checkdmarc",IReadOnlyList<string>? checks=null,string? targetService=null)
    {
        var f=new ExternalManagedFixture(await postgres.CreateDatabaseAsync(),adapter,checks);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        var now=f.Clock.GetUtcNow();
        db.Db.Organizations.Add(new Organization { Id=f.Org,Name="Synthetic managed",Timezone="Europe/Oslo",ReportLanguage="nb",Status="active",CreatedAt=now });
        await db.Db.SaveChangesAsync(Ct);
        await ExternalAssets.CreateAsync(db,f.Asset,adapter=="checkdmarc" ? ExternalTarget.Create("domain","example.test",null,null)
            : ExternalTarget.Create("service","example.test",targetService ?? (adapter=="ssh-audit" ? "ssh" : "tls"),adapter=="ssh-audit" ? 22 : 443),f.Actor,now,Ct);
        await ExternalProfiles.CreateAsync(db,new(f.Profile,1,adapter,f.Approval.ToolVersion,f.Approval.ToolSha256,
            f.Approval.RulesRevision,f.Approval.Checks),f.Actor,now,Ct);
        await ExternalScopes.CreateAsync(db,new(f.Scope,1,f.Asset,1,f.Profile,1,now,now.AddDays(1),"synthetic-managed-scope",null),f.Actor,now,Ct);
        await db.CommitAsync(Ct); return f;
    }

    public async Task<ExternalRunRecord> QueueAsync(Guid? run=null,ExternalManagedRegistry? registry=null,Guid? scope=null)
    {
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        var result=await ExternalManagedRuns.CreateAsync(db,run ?? Run,scope ?? Scope,1,Actor,registry ?? Registry,Clock,Ct);
        await db.CommitAsync(Ct); return result;
    }

    public async Task<JobLease> ClaimAsync(Guid? run=null)
    {
        await using var db=await Scopes.PlatformAsync(Ct);
        await using var command=new NpgsqlCommand("""
            update job set state='running',lease_token=lease_token+1,lease_until=@until,attempts=attempts+1
            where organization_id=@org and type='external_dns' and input_id=@input returning id,lease_token
            """,db.Connection,db.Transaction);
        command.Parameters.AddWithValue("org",Org); command.Parameters.AddWithValue("input",(run ?? Run).ToString("D"));
        command.Parameters.AddWithValue("until",Clock.GetUtcNow().AddMinutes(5));
        JobLease lease;
        await using (var reader=await command.ExecuteReaderAsync(Ct))
        { Assert.True(await reader.ReadAsync(Ct)); lease=new(reader.GetGuid(0),reader.GetInt64(1),"external_dns",Org,(run ?? Run).ToString("D"),null); }
        await db.CommitAsync(Ct); return lease;
    }

    public async Task BeginAsync(JobLease lease,ExternalManagedRegistry? registry=null,Guid? run=null)
    {
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        await ExternalManagedRuns.BeginAsync(db,lease,run ?? Run,registry ?? Registry,Clock,Ct); await db.CommitAsync(Ct);
    }

    public IExternalDnsAuthority Authority(JobLease lease,ExternalManagedRegistry? registry=null,Guid? run=null)=>
        new ExternalPersistentAuthority(Scopes,lease,run ?? Run,registry ?? Registry,Clock);

    public IExternalTransportAuthority TransportAuthority(JobLease lease,ExternalManagedRegistry? registry=null,Guid? run=null)=>
        new ExternalPersistentTransportAuthority(Scopes,lease,run ?? Run,registry ?? Registry,Clock);

    public async Task<ExternalManagedFixtureEvidence> TransportEvidenceAsync(JobLease lease,string mode="managed",IReadOnlyList<JsonElement>? typedChecks=null,Guid? run=null)
    {
        await Authority(lease,run:run).ReserveAsync("normalize","round:1",Ct);
        await TransportAuthority(lease,run:run).ReserveConnectionAsync(Ct);
        await TransportAuthority(lease,run:run).ReserveBytesAsync(8192,Ct);
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        var context=await ExternalManagedRuns.LockAsync(db,lease,run ?? Run,Registry,Clock,true,Ct);
        var output=JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion="sikkerheit-transport-output-v1",unsupportedCapabilities=Approval.Adapter switch
                { "testssl"=>new[] { "gost_engine" },"nuclei"=>new[] { "positive_only" },_=>[] },
            checks=typedChecks ?? new[] { JsonSerializer.SerializeToElement(new { checkId=Approval.Checks[0],status="observed",reasonCode=(string?)null,
                facts=Approval.Adapter=="testssl" ? JsonSerializer.SerializeToElement(new { weakCipherCount=0 })
                    : JsonSerializer.SerializeToElement(new { weakAlgorithmCount=0,hostKeyMinimumBits=(int?)null }) }) },
        },ApiJson.Options);
        var report=ExternalTransportReply.Parse(output,context.Binding).Report(context.Binding,Clock.GetUtcNow(),Clock.GetUtcNow());
        var id=Guid.NewGuid().ToString("D");var request=ExternalNormalizerAuthentication.Hash(Encoding.UTF8.GetBytes("synthetic-transport-request-"+id));
        var hash=ExternalNormalizerAuthentication.Hash(output);var binding=ExternalManagedEvidence.Binding(context,lease);
        var metadata=new ExternalTransportReceiptData(ExternalTransportAdmission.Binding(context,lease),new string('e',64),Registry.TransportSlots,
            Clock.GetUtcNow().ToUnixTimeSeconds()+10,Clock.GetUtcNow().ToUnixTimeSeconds());
        var proof=new ExternalNormalizationProof(id,request,Approval.ImageId,hash,mode,new string('0',64),binding);
        proof=proof with { Signature=ExternalTransportAuthentication.ProofSignature(key,proof,metadata) };
        return new(report,[new(output,proof) { Transport=metadata }]);
    }

    public async Task<ExternalManagedFixtureEvidence> EvidenceAsync(JobLease lease,string mode="managed")
    {
        await Authority(lease).ReserveAsync("normalize","round:1",Ct);
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        var context=await ExternalManagedRuns.LockAsync(db,lease,Run,Registry,Clock,true,Ct);
        var output=JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion="sikkerheit-checkdmarc-output-v1",state="result",queries=Array.Empty<object>(),needsPolicy=false,
            checks=new[] { new { checkId="spf",status="observed",reasonCode=(string?)null,facts=new { recordPresent=true,valid=true,lookupCount=0,allAction="fail" } } },
        },ApiJson.Options);
        var report=ExternalDnsWorkerReply.Parse(output,context.Binding.ExpectedChecks).Report(context.Binding,Clock.GetUtcNow(),Clock.GetUtcNow());
        var id=Guid.NewGuid().ToString("D"); var request=ExternalNormalizerAuthentication.Hash(Encoding.UTF8.GetBytes("synthetic-request-"+id));
        var hash=ExternalNormalizerAuthentication.Hash(output); var binding=ExternalManagedEvidence.Binding(context,lease);
        var signature=ExternalNormalizerAuthentication.Sign(key,ExternalNormalizerAuthentication.ReceiptProtocol,id,request,Approval.ImageId,binding,hash,mode);
        return new(report,[new(output,new(id,request,Approval.ImageId,hash,mode,signature,binding))]);
    }

    public async Task<ExternalImportReceipt> CompleteAsync(JobLease lease,ExternalManagedFixtureEvidence evidence,ExternalManagedRegistry? registry=null,Guid? run=null)
    {
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        var result=await ExternalManagedCompletion.CompleteAsync(db,lease,run ?? Run,registry ?? Registry,evidence.Report,evidence.Outputs,key,Clock,Ct);
        await db.CommitAsync(Ct); return result;
    }

    public async Task CloseAsync(JobLease lease,string state="cancelled",string reason="scope_inactive",Guid? run=null)
    {
        await using var db=await Scopes.OrganizationAsync(Org,Ct);
        await ExternalManagedCompletion.CloseWithoutEvidenceAsync(db,lease,run ?? Run,state,reason,Clock,Ct); await db.CommitAsync(Ct);
    }

    public async Task<ExternalExecutionRecord> ExecutionAsync(Guid? run=null)
    { await using var db=await Scopes.OrganizationAsync(Org,Ct); return (await ExternalExecutionData.FindAsync(db,run ?? Run,Ct))!; }

    public async Task ExecuteAsync(string sql,Action<NpgsqlCommand>? bind=null)
    {
        await using var db=await Scopes.OrganizationAsync(Org,Ct); await using var command=new NpgsqlCommand(sql,db.Connection,db.Transaction);
        command.Parameters.AddWithValue("org",Org); command.Parameters.AddWithValue("run",Run); command.Parameters.AddWithValue("scope",Scope);
        command.Parameters.AddWithValue("now",Clock.GetUtcNow()); bind?.Invoke(command);
        await command.ExecuteNonQueryAsync(Ct); await db.CommitAsync(Ct);
    }

    public async ValueTask DisposeAsync()=>await source.DisposeAsync();
}
