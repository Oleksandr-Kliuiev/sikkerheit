using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalTransportProtocolTests
{
    private static readonly byte[] Key=Enumerable.Range(1,32).Select(i=>(byte)i).ToArray();
    private static readonly DateTimeOffset Now=DateTimeOffset.Parse("2026-10-30T10:00:00Z");
    private static readonly string Image="sha256:"+new string('a',64);
    private static ExternalReportBinding Binding(string adapter="ssh-audit")=>new(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),1,1,
        adapter,adapter=="testssl" ? "3.2.4+sikkerheit.1" : "3.9.0",new string('a',64),"sha256:"+new string('b',64),
        adapter=="testssl" ? ["tls_ciphers"] : ["ssh_algorithms"],Now.AddHours(-1),Now.AddHours(1));

    private static byte[] Output(string adapter="ssh-audit")=>JsonSerializer.SerializeToUtf8Bytes(new
    {
        schemaVersion="sikkerheit-transport-output-v1",unsupportedCapabilities=adapter=="testssl" ? new[] { "gost_engine" } : [],
        checks=new[] { new { checkId=adapter=="testssl" ? "tls_ciphers" : "ssh_algorithms",status="observed",reasonCode=(string?)null,
            facts=adapter=="testssl" ? JsonSerializer.SerializeToElement(new { weakCipherCount=0 })
                : JsonSerializer.SerializeToElement(new { weakAlgorithmCount=0,hostKeyMinimumBits=(int?)null }) } },
    },ApiJson.Options);

    [Theory]
    [InlineData("ssh-audit")]
    [InlineData("testssl")]
    public void Minimized_report_is_bound_to_the_requested_subset_and_preserves_capability_gaps(string adapter)
    {
        var binding=Binding(adapter);var reply=ExternalTransportReply.Parse(Output(adapter),binding);
        var report=ExternalReports.Validate(reply.Report(binding,Now,Now.AddSeconds(1)),binding,Now.AddSeconds(1));
        Assert.Equal("completed",report.State);
        Assert.Equal(adapter=="testssl" ? ["gost_engine"] : Array.Empty<string>(),reply.UnsupportedCapabilities);
        Assert.Single(reply.Checks);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("duplicate")]
    [InlineData("missing")]
    [InlineData("raw")]
    [InlineData("unsupported")]
    public void Foreign_or_missing_checks_raw_metadata_and_wrong_capabilities_are_refused(string change)
    {
        var raw=System.Text.Encoding.UTF8.GetString(Output());
        raw=change switch
        {
            "unknown"=>raw.Replace("ssh_algorithms","tls_ciphers",StringComparison.Ordinal),
            "duplicate"=>raw.Replace("\"checks\":[","\"checks\":[],\"checks\":[",StringComparison.Ordinal),
            "missing"=>raw.Replace("\"checkId\":\"ssh_algorithms\"","\"checkId\":\"other\"",StringComparison.Ordinal),
            "raw"=>raw.Replace("\"checks\":[","\"rawBanner\":\"private\",\"checks\":[",StringComparison.Ordinal),
            _=>raw.Replace("\"unsupportedCapabilities\":[]","\"unsupportedCapabilities\":[\"gost_engine\"]",StringComparison.Ordinal),
        };
        Assert.Throws<ExternalValidationException>(()=>ExternalTransportReply.Parse(System.Text.Encoding.UTF8.GetBytes(raw),Binding()));
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("binding")]
    [InlineData("image")]
    [InlineData("mode")]
    [InlineData("signature")]
    [InlineData("output")]
    [InlineData("deadline")]
    [InlineData("dns_protocol")]
    [InlineData("admission")]
    [InlineData("capacity")]
    [InlineData("expired_grant")]
    [InlineData("accepted_future")]
    public void Receipt_requires_the_exact_managed_request_image_output_binding_and_protocol(string change)
    {
        var grant=new ExternalTransportGrant(new string('e',64),new string('d',64),2,Now.AddSeconds(10).ToUnixTimeSeconds());
        var request=ExternalTransportAuthentication.Request(new("ssh-audit","/tmp/synthetic.sock","example.invalid","ssh",["ssh_algorithms"]),
            Image,Key,Now.AddSeconds(80),new string('b',64),grant);
        var raw=Output();var hash=ExternalNormalizerAuthentication.Hash(raw);var requestHash=ExternalNormalizerAuthentication.Hash(request.Bytes);
        var protocol=change=="dns_protocol" ? ExternalNormalizerAuthentication.ReceiptProtocol : ExternalTransportAuthentication.ReceiptProtocol;
        var binding=change=="binding" ? new string('c',64) : request.ExecutionBinding;
        var image=change=="image" ? "sha256:"+new string('c',64) : Image;
        var mode=change=="mode" ? "qualification" : "managed";
        var metadata=new ExternalTransportReceiptData(change=="admission" ? new string('f',64) : grant.Binding,grant.TokenSha256,
            change=="capacity" ? 4 : 2,grant.ExpiresAt,change=="expired_grant" ? grant.ExpiresAt : change=="accepted_future" ? Now.AddSeconds(1).ToUnixTimeSeconds() : Now.ToUnixTimeSeconds());
        var proof=new ExternalNormalizationProof(request.Id,requestHash,image,hash,mode,"",binding);
        var signature=ExternalTransportAuthentication.ProofSignature(Key,proof,metadata);
        var receipt=JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol,requestId=request.Id,requestSha256=requestHash,imageId=image,executionBinding=binding,
            outputSha256=hash,executionMode=mode,output=Convert.ToBase64String(change=="output" ? [1,2,3] : raw),
            signature=change=="signature" ? new string('0',64) : signature,
            metadata.AdmissionBinding,metadata.GrantTokenSha256,metadata.Capacity,metadata.GrantExpiresAt,metadata.AcceptedAt,
        },ApiJson.Options);
        if(change=="valid") Assert.Equal(raw,ExternalTransportAuthentication.Verify(receipt,request,Image,Key,Now,grant).Output.ToArray());
        else Assert.Throws<ExternalValidationException>(()=>ExternalTransportAuthentication.Verify(receipt,request,Image,Key,
            change=="deadline" ? Now.AddSeconds(80) : Now,grant));
    }

    [Theory]
    [InlineData("ssh-audit","3.9.0","ssh_algorithms")]
    [InlineData("testssl","3.2.4+sikkerheit.1","tls_ciphers")]
    public void Server_registry_selects_only_exact_pinned_adapter_and_versions(string adapter,string version,string check)
    {
        var approval=new ExternalDnsApproval("transport-runner",Image,version,new string('a',64),"sha256:"+new string('b',64),[check]) { Adapter=adapter };
        var registry=new ExternalManagedRegistry([approval]);Assert.Equal(approval.Adapter,registry.Require(Binding(adapter)).Adapter);
        Assert.Throws<ExternalValidationException>(()=>registry.Require(Binding(adapter) with { ToolVersion="latest" }));
        Assert.Throws<ExternalValidationException>(()=>registry.Require(Binding(adapter) with { Adapter="checkdmarc" }));
    }
}
