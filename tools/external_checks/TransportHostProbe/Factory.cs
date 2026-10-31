using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.TransportHostQualification;

internal sealed class Factory(ProbeConfig config) : WebApplicationFactory<global::Program>
{
    internal static string Tool(string adapter)=>adapter=="nuclei" ? ExternalNucleiProfile.ToolSha256 : adapter=="ssh-audit"
        ? "3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812"
        : "96033ee5ad7e0fa3fdb65962b67dd222c1f8c5dfb58ef92f7d5afc22c58c6f7b";
    internal static string[] Checks(string adapter)=>adapter=="nuclei" ? ExternalNucleiProfile.Checks.Order(StringComparer.Ordinal).ToArray() : adapter=="ssh-audit" ? ["ssh_algorithms"]
        : ["certificate_chain","certificate_hostname","certificate_expiry","tls_protocols","tls_ciphers"];
    internal static string Version(string adapter)=>adapter=="nuclei" ? ExternalNucleiProfile.Version : adapter=="ssh-audit" ? "3.9.0" : "3.2.4+sikkerheit.1";
    internal static string Rules(ProbeConfig config)=>config.Adapter=="nuclei" ? ExternalNucleiProfile.RulesRevision : config.ImageId;
    internal static string Host(string adapter)=>adapter=="nuclei" ? "service.example.invalid" : "tls-lab.example";
    internal static string Service(string adapter)=>adapter=="nuclei" ? "http" : adapter=="ssh-audit" ? "ssh" : "tls";
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach(var (key,value) in new Dictionary<string,string?>
        {
            ["ConnectionStrings:Sikkerheit"]=config.AppConnectionString,["Auth:DevelopmentLogin"]="true",
            ["Database:MigrateOnStart"]="false",["Jobs:Enabled"]="false",
            ["Storage:LocalDirectory"]=Path.Combine(config.WorkDirectory,"files"),["SecurityLog:Directory"]=Path.Combine(config.WorkDirectory,"security"),
            ["ExternalChecks:Managed:Enabled"]="true",["ExternalChecks:Managed:RunnerId"]="transport-native",
            ["ExternalChecks:Managed:SocketPath"]=config.SocketPath,["ExternalChecks:Managed:TransportSocketPath"]=config.SocketPath,
            ["ExternalChecks:Managed:AuthenticationKeyFile"]=config.KeyFile,["ExternalChecks:Managed:TransportBrokerDirectory"]=config.BrokerDirectory,
            ["ExternalChecks:Managed:Profiles:0:RunnerId"]="transport-native",["ExternalChecks:Managed:Profiles:0:ImageId"]=config.ImageId,
            ["ExternalChecks:Managed:Profiles:0:Adapter"]=config.Adapter,
            ["ExternalChecks:Managed:TransportSlots"]="2",
            ["ExternalChecks:Managed:Profiles:0:ToolVersion"]=Version(config.Adapter),
            ["ExternalChecks:Managed:Profiles:0:ToolSha256"]=Tool(config.Adapter),["ExternalChecks:Managed:Profiles:0:RulesRevision"]=Rules(config),
        }) builder.UseSetting(key,value);
        var checks=Checks(config.Adapter);
        for(var i=0;i<checks.Length;i++) builder.UseSetting($"ExternalChecks:Managed:Profiles:0:Checks:{i}",checks[i]);
        builder.ConfigureLogging(logging=>logging.ClearProviders());
        builder.ConfigureServices(services=>
        {
            // Only destination resolution/connect is a loopback stand-in. Session, broker, authority, HMAC and intake remain real.
            services.RemoveAll<IExternalTransportResolver>();services.AddSingleton<IExternalTransportResolver>(new Resolver(config));
            services.RemoveAll<IExternalTransportBrokerFactory>();services.AddSingleton<IExternalTransportBrokerFactory>(new Brokers(config));
        });
    }
    private sealed class Resolver(ProbeConfig config) : IExternalTransportResolver
    {
        public Task<IReadOnlyList<IPAddress>> ResolveAsync(ExternalTarget target,CancellationToken ct)
        {
            Api.Require(target.Host==Host(config.Adapter) && target.Port==config.FixturePort,"logical_target_changed");
            return Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Parse("8.8.8.8")]);
        }
    }
    private sealed class Brokers(ProbeConfig config) : IExternalTransportBrokerFactory
    {
        public ExternalTransportBroker Open(IPAddress address,int port,IExternalTransportAuthority authority,DateTimeOffset deadline,CancellationToken ct)
        {
            Api.Require(address.Equals(IPAddress.Parse("8.8.8.8")) && port==config.FixturePort,"logical_pin_changed");
            return new(config.BrokerDirectory,IPAddress.Loopback,port,authority,deadline,TimeProvider.System,ct,qualificationLoopback:true);
        }
    }
    internal static X509Certificate2 Certificate()
    {
        using var key=RSA.Create(2048);var request=new CertificateRequest("CN=localhost",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        var names=new SubjectAlternativeNameBuilder();names.AddDnsName("localhost");names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(2));
    }
    internal void Listen(X509Certificate2 certificate)=>UseKestrel(k=>k.Listen(IPAddress.Loopback,0,listen=>
        listen.UseHttps(https=> { https.ServerCertificate=certificate;https.SslProtocols=SslProtocols.Tls12|SslProtocols.Tls13; })));
    internal HttpClient Client(X509Certificate2 certificate)
    {
        var address=new Uri(Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
        Api.Require(address.IsLoopback && address.Scheme=="https","loopback_https_required");
        return new(new HttpClientHandler { AllowAutoRedirect=false,UseCookies=true,
            ServerCertificateCustomValidationCallback=(_,peer,_,_)=>peer?.Thumbprint==certificate.Thumbprint })
            { BaseAddress=address,Timeout=TimeSpan.FromSeconds(30) };
    }
}
