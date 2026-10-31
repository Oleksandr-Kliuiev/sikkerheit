using System.Text;
using System.Text.Json;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Public synthetic approvals/key and minimized replies. Never invokes an adapter or network interface.</summary>
internal static class FleetExternalEvidence
{
    private static readonly byte[] Key=Enumerable.Range(0,32).Select(i=>(byte)i).ToArray();
    internal static ExternalDnsApproval[] Approvals()=>
    [
        Approval("checkdmarc","6.0.4",'1',["spf"]),
        Approval("testssl","3.2.4+sikkerheit.1",'2',["tls_ciphers"]),
        Approval("ssh-audit","3.9.0",'3',["ssh_algorithms"]),
        Approval("nuclei",ExternalNucleiProfile.Version,'4',ExternalNucleiProfile.Checks.Order().ToArray()),
    ];
    private static ExternalDnsApproval Approval(string adapter,string version,char image,IReadOnlyList<string> checks)=>
        new("synthetic-fleet","sha256:"+new string(image,64),version,
            adapter=="nuclei" ? ExternalNucleiProfile.ToolSha256 : new string('a',64),
            adapter=="nuclei" ? ExternalNucleiProfile.RulesRevision : "sha256:"+new string('b',64),checks) { Adapter=adapter };

    internal static async Task CompleteAsync(DbScopes scopes,JobLease lease,Guid run,ExternalManagedRegistry registry,TimeProvider clock,CancellationToken ct)
    {
        var authority=new ExternalPersistentAuthority(scopes,lease,run,registry,clock);
        await authority.ReserveAsync("normalize","round:1",ct);
        await using var read=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        var context=await ExternalManagedRuns.LockAsync(read,lease,run,registry,clock,true,ct);
        await read.CommitAsync(ct);
        var adapter=context.Binding.Adapter;
        if(adapter!="checkdmarc")
        {
            var transport=new ExternalPersistentTransportAuthority(scopes,lease,run,registry,clock);
            await transport.ReserveConnectionAsync(ct);await transport.ReserveBytesAsync(8192,ct);
        }
        var output=Output(adapter,context.Binding.ExpectedChecks);
        var now=clock.GetUtcNow();
        var report=adapter=="checkdmarc"
            ? ExternalDnsWorkerReply.Parse(output,context.Binding.ExpectedChecks).Report(context.Binding,now,now)
            : ExternalTransportReply.Parse(output,context.Binding).Report(context.Binding,now,now);
        var id=Guid.NewGuid().ToString("D");
        var request=ExternalNormalizerAuthentication.Hash(Encoding.UTF8.GetBytes("synthetic-fleet-request-"+id));
        var hash=ExternalNormalizerAuthentication.Hash(output);var binding=ExternalManagedEvidence.Binding(context,lease);
        var proof=new ExternalNormalizationProof(id,request,context.Approval.ImageId,hash,"managed",new string('0',64),binding);
        ExternalDnsAttestedOutput attested;
        if(adapter=="checkdmarc")
        {
            proof=proof with { Signature=ExternalNormalizerAuthentication.Sign(Key,ExternalNormalizerAuthentication.ReceiptProtocol,
                id,request,proof.ImageId,binding,hash,"managed") };
            attested=new(output,proof);
        }
        else
        {
            var metadata=new ExternalTransportReceiptData(ExternalTransportAdmission.Binding(context,lease),new string('e',64),registry.TransportSlots,
                now.ToUnixTimeSeconds()+10,now.ToUnixTimeSeconds());
            proof=proof with { Signature=ExternalTransportAuthentication.ProofSignature(Key,proof,metadata) };
            attested=new(output,proof) { Transport=metadata };
        }
        await using var db=await scopes.OrganizationAsync(lease.OrganizationId.Value,ct);
        await ExternalManagedCompletion.CompleteAsync(db,lease,run,registry,report,[attested],Key,clock,ct);await db.CommitAsync(ct);
    }

    private static byte[] Output(string adapter,IReadOnlyList<string> checks)
    {
        var rows=checks.Select(check=>new { checkId=check,status="observed",reasonCode=(string?)null,facts=adapter switch
        {
            "checkdmarc"=>JsonSerializer.SerializeToElement(new { recordPresent=true,valid=true,lookupCount=0,allAction="fail",
                authorization=new { complete=true,ipv4PassPrefixMinimum=(int?)null,ipv6PassPrefixMinimum=(int?)null } }),
            "testssl"=>JsonSerializer.SerializeToElement(new { weakCipherCount=0 }),
            "ssh-audit"=>JsonSerializer.SerializeToElement(new { weakAlgorithmCount=0,hostKeyMinimumBits=(int?)null }),
            "nuclei"=>JsonSerializer.SerializeToElement(new { matched=true,evidenceKind="content" }),
            _=>throw new InvalidOperationException("Synthetic adapter allowlist violated"),
        } }).ToArray();
        return adapter=="checkdmarc"
            ? JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion="sikkerheit-checkdmarc-output-v1",state="result",queries=Array.Empty<object>(),needsPolicy=false,checks=rows },ApiJson.Options)
            : JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion="sikkerheit-transport-output-v1",
                unsupportedCapabilities=adapter switch { "testssl"=>new[] { "gost_engine" },"nuclei"=>new[] { "positive_only" },_=>[] },checks=rows },ApiJson.Options);
    }
}
