using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalNucleiProfileTests
{
    private static readonly byte[] Key=Enumerable.Range(1,32).Select(i=>(byte)i).ToArray();
    private static readonly DateTimeOffset Now=DateTimeOffset.Parse("2026-10-30T10:00:00Z");
    private static readonly string Image="sha256:"+new string('a',64);
    private static readonly string[] Checks=["sikkerheit-directory-index","sikkerheit-git-head","sikkerheit-docker-catalog"];
    private static ExternalDnsApproval Approval()=>new("nuclei-runner",Image,ExternalNucleiProfile.Version,
        ExternalNucleiProfile.ToolSha256,ExternalNucleiProfile.RulesRevision,Checks) { Adapter="nuclei" };
    private static ExternalReportBinding Binding()=>new(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),1,1,"nuclei",
        ExternalNucleiProfile.Version,ExternalNucleiProfile.ToolSha256,ExternalNucleiProfile.RulesRevision,
        Checks,Now.AddHours(-1),Now.AddHours(1));

    [Fact]
    public void Reviewed_metadata_and_template_ids_are_pinned_independently_of_the_configured_image()
    {
        Assert.Single(new ExternalManagedRegistry([Approval()]).List());
        Assert.Single(new ExternalManagedRegistry([Approval() with { Checks=[Checks[0]] }]).List());
        foreach(var invalid in new[] { Approval() with { ToolVersion="latest" },
            Approval() with { ToolSha256=new string('a',64) },Approval() with { RulesRevision="sha256:"+new string('b',64) },
            Approval() with { Checks=["git-config"] },Approval() with { Checks=[Checks[0],Checks[0]] } })
            Assert.Throws<ExternalValidationException>(()=>new ExternalManagedRegistry([invalid]));
        var registry=new ExternalManagedRegistry([Approval()]);
        Assert.Equal("nuclei",registry.Require(Binding()).Adapter);
        Assert.Throws<ExternalValidationException>(()=>registry.Require(Binding() with { ExpectedChecks=[Checks[0]] }));
    }

    [Theory]
    [InlineData("nuclei",8443,true)]
    [InlineData("nuclei",0,false)]
    [InlineData("nuclei",65536,false)]
    [InlineData("nuclei",null,false)]
    [InlineData("ssh-audit",null,true)]
    [InlineData("testssl",null,true)]
    [InlineData("ssh-audit",22,false)]
    public void Only_nuclei_carries_the_server_bound_port_in_the_authenticated_input(string adapter,int? port,bool accepted)
    {
        var input=new ExternalTransportWorkerInput(adapter,"/tmp/synthetic.sock","example.invalid",
            adapter=="nuclei" ? "https" : "ssh",Checks) { Port=port };
        var grant=new ExternalTransportGrant(new string('e',64),new string('d',64),2,Now.AddSeconds(10).ToUnixTimeSeconds());
        if(!accepted)
        { Assert.Throws<ExternalValidationException>(()=>ExternalTransportAuthentication.Request(input,Image,Key,Now.AddSeconds(80),new string('b',64),grant));return; }
        var request=ExternalTransportAuthentication.Request(input,Image,Key,Now.AddSeconds(80),new string('b',64),grant);
        using var outer=JsonDocument.Parse(request.Bytes);
        using var worker=JsonDocument.Parse(Convert.FromBase64String(outer.RootElement.GetProperty("input").GetString()!));
        Assert.Equal(adapter=="nuclei",worker.RootElement.TryGetProperty("port",out var field));
        if(adapter=="nuclei") Assert.Equal(8443,field.GetInt32());
    }

    [Theory]
    [InlineData("positive",true)]
    [InlineData("no_match",true)]
    [InlineData("false",false)]
    [InlineData("version",false)]
    [InlineData("missing_limit",false)]
    [InlineData("foreign_limit",false)]
    public void Positive_only_is_required_and_neither_no_match_nor_version_metadata_become_clean(string mode,bool accepted)
    {
        var rows=Checks.Select(id=>JsonSerializer.SerializeToElement(new { checkId=id,
            status=mode=="no_match" ? "unsupported" : "observed",reasonCode=mode=="no_match" ? "unsupported" : null,
            facts=mode=="no_match" ? (object?)null : new { matched=mode!="false",evidenceKind=mode=="version" ? "version" : "content" } })).ToArray();
        var output=JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion="sikkerheit-transport-output-v1",checks=rows,
            unsupportedCapabilities=mode=="missing_limit" ? Array.Empty<string>() : new[] { mode=="foreign_limit" ? "gost_engine" : "positive_only" } },ApiJson.Options);
        if(!accepted) { Assert.Throws<ExternalValidationException>(()=>ExternalTransportReply.Parse(output,Binding()));return; }
        var binding=Binding();var reply=ExternalTransportReply.Parse(output,binding);
        var report=ExternalReports.Validate(reply.Report(binding,Now,Now),binding,Now);
        Assert.Equal(mode=="no_match" ? "partial" : "completed",report.State);Assert.Equal(3,reply.Checks.Count);
        Assert.All(reply.Checks,row=>Assert.Equal(mode=="no_match" ? "unsupported" : "observed",row.GetProperty("status").GetString()));
        Assert.Equal(["positive_only"],reply.UnsupportedCapabilities);
    }
}
