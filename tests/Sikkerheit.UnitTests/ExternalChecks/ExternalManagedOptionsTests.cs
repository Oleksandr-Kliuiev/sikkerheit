using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalManagedOptionsTests
{
    private sealed class Environment : IHostEnvironment
    {
        public string EnvironmentName { get; set; }="Testing";
        public string ApplicationName { get; set; }="Synthetic";
        public string ContentRootPath { get; set; }="/tmp";
        public IFileProvider ContentRootFileProvider { get; set; }=new NullFileProvider();
    }
    private static ExternalDnsApproval Approval()=>new("synthetic-runner","sha256:"+new string('c',64),"6.0.4",new string('a',64),"sha256:"+new string('b',64),["spf"]);

    [Fact]
    public void Disabled_configuration_ignores_profiles_instead_of_exposing_approval()
    {
        var registry=new ExternalManagedOptions { Profiles=[Approval()] }.Registry(new Environment());Assert.Empty(registry.List());
    }

    [Theory]
    [InlineData("socket")]
    [InlineData("key")]
    [InlineData("runner")]
    [InlineData("profiles")]
    public void Enabled_configuration_requires_complete_server_owned_paths_and_profiles(string missing)
    {
        var options=new ExternalManagedOptions { Enabled=true,RunnerId=missing=="runner" ? "different" : "synthetic-runner",
            SocketPath=missing=="socket" ? "relative.sock" : "/tmp/synthetic.sock",
            AuthenticationKeyFile=missing=="key" ? "relative.key" : "/tmp/synthetic.key",Profiles=missing=="profiles" ? [] : [Approval()] };
        Assert.Throws<InvalidOperationException>(()=>options.Registry(new Environment()));
    }

    [Fact]
    public void Qualification_is_not_a_host_configuration_switch()
    {
        Assert.DoesNotContain(typeof(ExternalManagedOptions).GetProperties(),p=>p.Name.Contains("Qualification",StringComparison.Ordinal));
        var options=new ExternalManagedOptions { Enabled=true,RunnerId="synthetic-runner",SocketPath="/tmp/synthetic.sock",
            AuthenticationKeyFile="/tmp/synthetic.key",Profiles=[Approval()] };
        Assert.Single(options.Registry(new Environment()).List());
        if(!OperatingSystem.IsLinux()) Assert.Throws<InvalidOperationException>(()=>options.Registry(new Environment { EnvironmentName="Production" }));
    }

    [Theory]
    [InlineData("length")]
    [InlineData("zero")]
    [InlineData("public")]
    public void Invalid_private_key_is_rejected_before_socket_access(string fault)
    {
        var path=Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path,fault=="length" ? new byte[16] : fault=="zero" ? new byte[32] : Enumerable.Range(0,32).Select(i=>(byte)i).ToArray());
            if(!OperatingSystem.IsWindows()) File.SetUnixFileMode(path,fault=="public" ? UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.OtherRead : UnixFileMode.UserRead|UnixFileMode.UserWrite);
            var approval=Approval();var options=new ExternalManagedOptions { Enabled=true,Profiles=[approval],AuthenticationKeyFile=path,SocketPath="/missing/unused.sock" };
            if(fault!="public" || !OperatingSystem.IsWindows())
                Assert.Equal("normalizer_unavailable",Assert.Throws<ExternalValidationException>(()=>new ExternalDnsSessionFactory(options,TimeProvider.System).Open(approval,new string('d',64))).Code);
        }
        finally { File.Delete(path); }
    }
}
