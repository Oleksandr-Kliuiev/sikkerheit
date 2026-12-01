using System.Globalization;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalTransportAdmissionTests
{
    private static readonly DateTimeOffset Now=DateTimeOffset.Parse("2026-10-30T12:00:00Z");
    private static readonly byte[] Key=Enumerable.Range(1,32).Select(v=>(byte)v).ToArray();
    private static readonly string Image="sha256:"+new string('a',64);
    private static readonly string Binding=new('b',64);
    private static byte[] Reply(ExternalNormalizerRequest request,string state="granted",int capacity=2,string? change=null)
    {
        var token=state=="granted" ? new string('e',64) : null;
        var expiry=state=="granted" ? Now.AddSeconds(10).ToUnixTimeSeconds() : 0;
        var tokenHash=token is null ? "-" : ExternalNormalizerAuthentication.Hash(Encoding.ASCII.GetBytes(token));
        var binding=change=="binding" ? new string('c',64) : Binding;
        var protocol=ExternalTransportAdmission.ReceiptProtocol;
        var hash=ExternalNormalizerAuthentication.Hash(request.Bytes);
        var signature=ExternalNormalizerAuthentication.Sign(Key,protocol,request.Id,hash,"admit",state,Image,binding,
            capacity.ToString(CultureInfo.InvariantCulture),expiry.ToString(CultureInfo.InvariantCulture),tokenHash);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol,requestId=request.Id,requestSha256=hash,operation="admit",status=state,imageId=Image,
            admissionBinding=binding,capacity,grantExpiresAt=expiry,tokenSha256=tokenHash,token=change=="token" ? new string('f',64) : token,
            signature=change=="signature" ? new string('0',64) : signature,
        },ApiJson.Options);
    }
    [Theory]
    [InlineData("granted")]
    [InlineData("busy")]
    public void Signed_admission_exposes_the_exact_capacity_without_an_execution_deadline(string state)
    {
        var request=ExternalTransportAdmission.Request("admit",Image,Binding,null,Key,Now);
        var result=ExternalTransportAdmission.Verify(Reply(request,state),request,"admit",Image,Key,Now,2);
        Assert.Equal(state,result.Status);
        if(state=="busy") Assert.Null(result.Grant);
        else
        { Assert.Equal(Now.AddSeconds(10).ToUnixTimeSeconds(),result.Grant!.ExpiresAt);Assert.Equal(2,result.Grant.Capacity);Assert.Equal(Binding,result.Grant.Binding); }
    }
    [Theory]
    [InlineData("binding")]
    [InlineData("token")]
    [InlineData("signature")]
    [InlineData("capacity")]
    [InlineData("deadline")]
    public void Foreign_unsigned_expired_or_mismatched_capacity_never_authorizes_execution(string change)
    {
        var request=ExternalTransportAdmission.Request("admit",Image,Binding,null,Key,Now);
        var raw=Reply(request,capacity:change=="capacity" ? 1 : 2,change:change);
        var error=Assert.Throws<ExternalValidationException>(()=>ExternalTransportAdmission.Verify(raw,request,"admit",Image,Key,
            change=="deadline" ? Now.AddSeconds(5) : Now,2));
        Assert.Equal(change=="capacity" ? "normalizer_capacity_mismatch" : "normalizer_receipt_invalid",error.Code);
    }
    [Fact]
    public void Local_enabled_configuration_rejects_more_host_execution_threads_than_runner_slots()
    {
        var profile=new ExternalDnsApproval("runner",Image,"3.9.0",new string('a',64),"sha256:"+new string('b',64),["ssh_algorithms"]) { Adapter="ssh-audit" };
        var options=new ExternalManagedOptions { Enabled=true,Profiles=[profile],TransportSlots=2 };
        options.ValidateConcurrency(new JobExecutionOptions { ExternalConcurrency=2 });
        Assert.Throws<InvalidOperationException>(()=>options.ValidateConcurrency(new JobExecutionOptions { ExternalConcurrency=3 }));
        new ExternalManagedOptions { Enabled=false,Profiles=[profile],TransportSlots=1 }.ValidateConcurrency(new JobExecutionOptions { ExternalConcurrency=4 });
    }
}
