using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Synthetic signed runner for HTTP/job/DB tests. No real scanner, network, key file or production approval.</summary>
public sealed class FakeExternalDns : IExternalDnsSessionFactory,IExternalDnsNetwork
{
    private sealed record Check(string CheckId,string Status,string? ReasonCode,object? Facts);
    private readonly byte[] key=Enumerable.Range(0,32).Select(i=>(byte)i).ToArray();
    public bool Block { get; init; }
    public string Fault { get; init; }="";
    public int Calls;
    public JsonElement? SpfFacts { get; set; }
    public bool DmarcUnavailable { get; set; }
    public TaskCompletionSource Started { get; }=new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Cancelled { get; }=new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Configure(ApiFactory factory)
    {
        foreach(var pair in new Dictionary<string,string?>
        {
            ["Enabled"]="true",["RunnerId"]="synthetic-runner",["SocketPath"]="/tmp/sikkerheit-synthetic-unused.sock",
            ["AuthenticationKeyFile"]="/tmp/sikkerheit-synthetic-unused.key",["Profiles:0:RunnerId"]="synthetic-runner",
            ["Profiles:0:ImageId"]="sha256:"+new string('c',64),["Profiles:0:ToolVersion"]="6.0.4",
            ["Profiles:0:ToolSha256"]=new string('a',64),["Profiles:0:RulesRevision"]="sha256:"+new string('b',64),
            ["Profiles:0:Checks:0"]="spf",["Profiles:0:Checks:1"]="dmarc",
        }) factory.Settings["ExternalChecks:Managed:"+pair.Key]=pair.Value;
        factory.ConfigureExtraServices=services=>
        {
            services.RemoveAll<IExternalDnsSessionFactory>();services.AddSingleton<IExternalDnsSessionFactory>(this);
            services.RemoveAll<IExternalDnsNetwork>();services.AddSingleton<IExternalDnsNetwork>(this);
        };
    }

    public ExternalDnsSession Open(ExternalDnsApproval approval,string executionBinding)=>new(key,async (input,ct)=>
    {
        Interlocked.Increment(ref Calls);Started.TrySetResult();
        if(Block)
        {
            try { await Task.Delay(Timeout.Infinite,ct); }
            catch(OperationCanceledException) { Cancelled.TrySetResult();throw; }
        }
        var checks=input.Checks.Select(c=>c switch
        {
            "spf"=>new Check(c,"observed",null,SpfFacts is { } spf ? spf : (object)new { recordPresent=true,valid=true,lookupCount=0,allAction="fail",
                authorization=new { complete=true,ipv4PassPrefixMinimum=(int?)null,ipv6PassPrefixMinimum=(int?)null } }),
            "dmarc" when DmarcUnavailable=>new Check(c,"error","timeout",null),
            "dmarc"=>new Check(c,"observed",null,new { recordPresent=true,valid=true,policy="reject",subdomainPolicy=(string?)null,
                legacyPercentage=new { valid=true,value=100 } }),
            _=>new Check(c,"unsupported","unsupported",null),
        }).ToArray();
        var output=JsonSerializer.SerializeToUtf8Bytes(new
        { schemaVersion="sikkerheit-checkdmarc-output-v1",state="result",queries=Array.Empty<object>(),needsPolicy=false,checks },ApiJson.Options);
        var id=Guid.NewGuid().ToString("D");var request=ExternalNormalizerAuthentication.Hash(Encoding.UTF8.GetBytes("synthetic-request-"+id));
        var hash=ExternalNormalizerAuthentication.Hash(output);var mode=Fault=="qualification" ? "qualification" : "managed";
        var binding=Fault=="binding" ? new string('0',64) : executionBinding;
        var signature=ExternalNormalizerAuthentication.Sign(key,ExternalNormalizerAuthentication.ReceiptProtocol,id,request,approval.ImageId,binding,hash,mode);
        if(Fault=="signature") signature=new string('0',64);
        return new(output,new(id,request,approval.ImageId,hash,mode,signature,binding));
    });

    public Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question,CancellationToken ct)=>
        throw new InvalidOperationException("No network is expected in this synthetic pipeline fixture");
    public Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain,CancellationToken ct)=>
        throw new InvalidOperationException("No network is expected in this synthetic pipeline fixture");
}
