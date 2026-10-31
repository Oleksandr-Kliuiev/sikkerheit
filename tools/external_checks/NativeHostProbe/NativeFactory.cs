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

namespace Sikkerheit.NativeHostQualification;

internal sealed class NativeFactory(ProbeConfig config, NativeNetwork network) : WebApplicationFactory<global::Program>
{
    public static readonly string[] Checks = ["spf", "dmarc", "dnssec", "mta_sts", "tls_reporting"];
    public const string Wheel = "5b17606aea365bbc52498b3e1c2705d3fdcd6ef5c8952b7fcab3bd61dc428bc2";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach (var (key, value) in new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sikkerheit"] = config.AppConnectionString,
            ["Auth:DevelopmentLogin"] = "true", ["Database:MigrateOnStart"] = "false", ["Jobs:Enabled"] = "false",
            ["Storage:LocalDirectory"] = Path.Combine(config.WorkDirectory, "files"),
            ["SecurityLog:Directory"] = Path.Combine(config.WorkDirectory, "security"),
            ["ExternalChecks:Managed:Enabled"] = "true", ["ExternalChecks:Managed:RunnerId"] = "native-lab",
            ["ExternalChecks:Managed:SocketPath"] = config.SocketPath,
            ["ExternalChecks:Managed:AuthenticationKeyFile"] = config.KeyFile,
            ["ExternalChecks:Managed:Profiles:0:RunnerId"] = "native-lab",
            ["ExternalChecks:Managed:Profiles:0:ImageId"] = config.ImageId,
            ["ExternalChecks:Managed:Profiles:0:ToolVersion"] = "6.0.4",
            ["ExternalChecks:Managed:Profiles:0:ToolSha256"] = Wheel,
            ["ExternalChecks:Managed:Profiles:0:RulesRevision"] = config.ImageId,
        }) builder.UseSetting(key, value);
        for (var i = 0; i < Checks.Length; i++) builder.UseSetting($"ExternalChecks:Managed:Profiles:0:Checks:{i}", Checks[i]);
        builder.ConfigureLogging(logging => logging.ClearProviders());
        builder.ConfigureServices(services =>
        {
            // Session factory, normalizer transport, registry, JobRunner, persistent authority and intake remain real.
            if (config.LiveDomain is null)
            {
                services.RemoveAll<IExternalDnsNetwork>();
                services.AddSingleton<IExternalDnsNetwork>(network);
            }
        });
    }

    public static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName("localhost"); names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(2));
    }

    public void Listen(X509Certificate2 certificate) => UseKestrel(k => k.Listen(IPAddress.Loopback, 0, listen =>
        listen.UseHttps(https => { https.ServerCertificate = certificate; https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; })));

    public HttpClient Client(X509Certificate2 certificate)
    {
        var address = new Uri(Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
        if (!address.IsLoopback || address.Scheme != "https") throw new InvalidOperationException("loopback_https_required");
        return new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = true,
            ServerCertificateCustomValidationCallback = (_, peer, _, _) => peer?.Thumbprint == certificate.Thumbprint })
            { BaseAddress = address, Timeout = TimeSpan.FromSeconds(30) };
    }
}

internal sealed class NativeNetwork : IExternalDnsNetwork
{
    private readonly SyntheticDnsNetwork fixture = new(false, false);
    public bool Block { get; set; }
    public int Calls { get; private set; }
    public int PolicyCalls { get; private set; }
    public TaskCompletionSource Started { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Cancelled { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public void Reset(bool block)
    {
        Block = block; Calls = 0; PolicyCalls = 0;
        Started = new(TaskCreationOptions.RunContinuationsAsynchronously); Cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
    public async Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question, CancellationToken ct)
    {
        Calls++; Started.TrySetResult();
        if (Block)
        {
            try { await Task.Delay(Timeout.Infinite, ct); }
            catch (OperationCanceledException) { Cancelled.TrySetResult(); throw; }
        }
        return await fixture.QueryAsync(question, ct);
    }
    public Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain, CancellationToken ct)
    { PolicyCalls++; return fixture.PolicyAsync(domain, ct); }
}
