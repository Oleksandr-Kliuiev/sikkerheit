using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Real loopback TCP/TLS reverse proxy, ephemeral ports/certificate; no machine trust or deployed targets.</summary>
public sealed class LoopbackHttpsProxy(WebApplication proxy, HttpClient upstream, X509Certificate2 certificate) : IAsyncDisposable
{
    public static async Task<LoopbackHttpsProxy> StartAsync(ApiFactory factory, CancellationToken ct)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName("localhost"); names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(2));
        factory.UseKestrel(k => k.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(cert)));
        var target = new Uri(factory.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
        if (!target.IsLoopback) throw new InvalidOperationException("Laboratory target must be loopback");
        var client = new HttpClient(new HttpClientHandler { MaxConnectionsPerServer = 64, AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, _) => peer?.Thumbprint == cert.Thumbprint }) { BaseAddress = target };
        var builder = WebApplication.CreateSlimBuilder(); builder.Logging.ClearProviders(); builder.Logging.AddConsole().SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(https =>
        { https.ServerCertificate = cert; https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; })));
        var app = builder.Build();
        app.Run(async context =>
        {
            using var message = new HttpRequestMessage(new HttpMethod(context.Request.Method), context.Request.Path + context.Request.QueryString);
            if (context.Request.ContentLength is > 0 || context.Request.Headers.ContainsKey("Transfer-Encoding"))
                message.Content = new StreamContent(context.Request.Body);
            foreach (var header in context.Request.Headers)
            {
                if (header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                    header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                    header.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
                if (!message.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
                    message.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }
            using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, context.RequestAborted);
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers.Concat(response.Content.Headers))
                if (!header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) context.Response.Headers[header.Key] = header.Value.ToArray();
            await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
        });
        try
        {
            await app.StartAsync(ct);
            var address = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
            var thumbprint = cert.Thumbprint;
            factory.NetworkClientFactory = cookies => new HttpClient(new HttpClientHandler
            {
                UseCookies = cookies, AllowAutoRedirect = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, peer, _, _) => peer?.Thumbprint == thumbprint,
            }) { BaseAddress = address, Timeout = TimeSpan.FromSeconds(60) };
            return new(app, client, cert);
        }
        catch { await app.DisposeAsync(); client.Dispose(); cert.Dispose(); throw; }
    }

    public async ValueTask DisposeAsync()
    {
        await proxy.StopAsync(); await proxy.DisposeAsync(); upstream.Dispose(); certificate.Dispose();
    }
}
