using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalManagedRegistryTests
{
    private static ExternalDnsApproval Approval()=>new("dns-runner","sha256:"+new string('c',64),"6.0.4",new string('a',64),
        "sha256:"+new string('b',64),["spf","dmarc"]);
    private static ExternalReportBinding Binding()=>new(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),1,1,"checkdmarc","6.0.4",
        new string('a',64),"sha256:"+new string('b',64),["dmarc","spf"],DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddHours(1));

    [Fact]
    public void Order_is_not_a_different_approval_and_input_lists_are_copied()
    {
        var checks=new List<string> { "spf","dmarc" }; var approval=Approval() with { Checks=checks };
        var registry=new ExternalManagedRegistry([approval]); checks.Clear();
        var found=registry.Require(Binding()); Assert.Equal(new[] { "dmarc","spf" },found.Checks);
        Assert.Equal(ExternalManagedRegistry.Hash(Approval()),ExternalManagedRegistry.Hash(found));
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("version")]
    [InlineData("tool")]
    [InlineData("rules")]
    [InlineData("checks")]
    [InlineData("adapter")]
    [InlineData("ambiguous")]
    public void User_profile_alone_or_near_match_cannot_authorize_execution(string difference)
    {
        var b=Binding(); var entries=new[] { Approval() };
        switch(difference)
        {
            case "empty": entries=[]; break;
            case "version": b=b with { ToolVersion="6.0.5" }; break;
            case "tool": b=b with { ToolSha256=new string('d',64) }; break;
            case "rules": b=b with { RulesRevision="sha256:"+new string('d',64) }; break;
            case "checks": b=b with { ExpectedChecks=["spf"] }; break;
            case "adapter": b=b with { Adapter="testssl" }; break;
            case "ambiguous": entries=[Approval(),Approval() with { ImageId="sha256:"+new string('d',64) }]; break;
        }
        Assert.Equal("approval_removed",Assert.Throws<ExternalValidationException>(()=>new ExternalManagedRegistry(entries).Require(b)).Code);
    }

    [Theory]
    [InlineData("image")]
    [InlineData("runner")]
    [InlineData("version")]
    [InlineData("checks")]
    [InlineData("duplicate")]
    public void Registry_rejects_unpinned_or_invalid_configuration(string difference)
    {
        var a=Approval();
        a=difference switch
        {
            "image"=>a with { ImageId="latest" },"runner"=>a with { RunnerId="x\nsecret" },
            "version"=>a with { ToolVersion="latest" },"checks"=>a with { Checks=["unknown"] },_=>a,
        };
        Assert.Equal("invalid_managed_registry",Assert.Throws<ExternalValidationException>(()=>
            new ExternalManagedRegistry(difference=="duplicate" ? [a,a] : [a])).Code);
    }
}
