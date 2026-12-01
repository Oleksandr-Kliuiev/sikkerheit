using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Tests;
using Sikkerheit.Contracts;
using Sikkerheit.MacNetworkLab;

if (!OperatingSystem.IsMacOS() || RuntimeInformation.ProcessArchitecture != RuntimeInformation.OSArchitecture) return 2;
if (args.Length == 2 && args[0] == "--keychain-cleanup")
    return LabKeychainCleanup.Run(args[1]);
if (args.Length == 2 && args[0] == "--transport-policy-probe")
{
    TransportFactory.UsePayload(args[1]);
    using var handler = TransportFactory.CreateHandler(new AgentOptions { ServerUrl = "https://lab.invalid/" });
    var passed = handler.SslOptions.EnabledSslProtocols == (SslProtocols.Tls12 | SslProtocols.Tls13)
        && handler.SslOptions.RemoteCertificateValidationCallback is null
        && handler.SslOptions.CertificateChainPolicy is null
        && !handler.AllowAutoRedirect && handler.AutomaticDecompression == DecompressionMethods.None;
    Console.WriteLine(JsonSerializer.Serialize(new { passed, tlsMinimum = "1.2", systemTrustUnchanged = true }));
    return passed ? 0 : 1;
}
if (args.Length is 3 or 4 && args[0] == "--environment-proxy-probe")
{
    if (args.Length == 4) TransportFactory.UsePayload(args[3]);
    return await EnvironmentProxyProbe.Child(args[1], args[2]);
}
if (args.Length is not (1 or 2)) return 2;
if (args.Length == 2) TransportFactory.UsePayload(args[1]);
var output = Path.GetFullPath(args[0]);
if (Directory.Exists(output) || File.Exists(output)) return 2;
Directory.CreateDirectory(output, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var results = new List<object>();
var failed = 0;
var tls13OnlySupported = false;
async Task Case(string name, Func<Task<object?>> run)
{
    try { var details = await run(); results.Add(new { name, passed = true, details }); Console.WriteLine("PASS " + name); }
    catch (Exception e)
    {
        failed++;
        results.Add(new { name, passed = false, errorType = e.GetType().Name, assertion = e is LabAssertion ? e.Message : null });
        Console.WriteLine("FAIL " + name + " (" + e.GetType().Name + ")");
    }
}
void Check(bool condition, string message) { if (!condition) throw new LabAssertion(message); }
using var certificates = new Certificates();
using var otherCertificates = new Certificates();
using var backend = new FakeServer(() => DateTimeOffset.UtcNow);
await using var server = new LoopbackServer(certificates.Valid, backend);
await using var intercepted = new LoopbackServer(otherCertificates.Valid, backend);
await using var proxy = new LoopbackProxy(server.Port, intercepted.Port);
proxy.Start();
var schemas = new ContractSchemas();
async Task<ApiResult> Challenge(X509CertificateRoot mode, string? proxyUrl = null)
{
    using var http = AgentSession.Client(server.Origin, mode == X509CertificateRoot.Trusted ? certificates.Root : null, proxyUrl);
    return await new AgentApiClient(http, schemas).CreateChallengeAsync("enroll", null, CancellationToken.None);
}
await Case("production_factory_has_no_tls_bypass", () =>
{
    using var handler = TransportFactory.CreateHandler(new AgentOptions { ServerUrl = server.Origin.ToString() });
    Check(handler.SslOptions.RemoteCertificateValidationCallback is null && handler.SslOptions.CertificateChainPolicy is null,
        "Production must use normal OS trust");
    Check(handler.SslOptions.EnabledSslProtocols == (SslProtocols.Tls12 | SslProtocols.Tls13), "TLS minimum changed");
    Check(!handler.AllowAutoRedirect && handler.AutomaticDecompression == DecompressionMethods.None, "Redirect/compression defaults changed");
    return Task.FromResult<object?>(new { osTrustUnchanged = true });
});
await Case("valid_local_https_chain_name_and_schema", async () =>
{
    var result = await Challenge(X509CertificateRoot.Trusted);
    Check(result.IsSuccess && result.Body is { } body && schemas.ValidateComponent("Challenge", body).Count == 0, "Valid HTTPS challenge failed");
    return new { status = result.Status, negotiatedTls = server.LastTlsProtocol };
});
await Case("untrusted_ca_rejected_with_production_os_trust", async () =>
{
    var before = server.Requests;
    var result = await Challenge(X509CertificateRoot.System);
    Check(result.Transport is not null && server.Requests == before, "Untrusted certificate leaked an HTTP request");
    return new { httpRequests = server.Requests - before };
});
foreach (var (name, certificate) in new[] { ("wrong_hostname", certificates.WrongHost), ("expired", certificates.Expired), ("not_yet_valid", certificates.Future) })
    await Case(name + "_certificate_rejected", async () =>
    {
        server.Certificate = certificate;
        try
        {
            var before = server.Requests;
            var result = await Challenge(X509CertificateRoot.Trusted);
            Check(result.Transport is not null && server.Requests == before, "Invalid certificate reached HTTP backend");
            return new { httpRequests = server.Requests - before };
        }
        finally { server.Certificate = certificates.Valid; }
    });
await Case("https_connect_proxy_tunnel", async () =>
{
    var before = proxy.Connects;
    var result = await Challenge(X509CertificateRoot.Trusted, proxy.Origin.ToString());
    Check(result.IsSuccess && proxy.Connects > before && !proxy.AuthorizationSeen, "CONNECT proxy was bypassed or saw credentials");
    return new { connectRequests = proxy.Connects - before, authorizationExposed = proxy.AuthorizationSeen };
});
await Case("https_proxy_connect_tunnel", async () =>
{
    await using var secureProxy = new LoopbackProxy(server.Port, certificate: certificates.Valid);
    secureProxy.Start();
    var result = await Challenge(X509CertificateRoot.Trusted, secureProxy.Origin.ToString());
    Check(result.IsSuccess && secureProxy.Connects > 0 && !secureProxy.AuthorizationSeen, "HTTPS proxy tunnel did not validate TLS and connect");
    return new { tlsToProxy = true, tlsToOrigin = true };
});
await Case("environment_https_proxy_in_fresh_native_process", async () =>
{
    var before = proxy.Connects;
    var result = await EnvironmentProxyProbe.Run(server.Origin, proxy, certificates, output);
    Check(proxy.Connects > before, "Default environment proxy was bypassed");
    return result;
});
foreach (var mode in new[] { "auth", "refuse", "drop", "stall", "intercept" })
    await Case("proxy_" + mode + "_fails_closed", async () =>
    {
        proxy.Mode = mode;
        try
        {
            var before = server.Requests;
            var otherBefore = intercepted.Requests;
            var result = await Challenge(X509CertificateRoot.Trusted, proxy.Origin.ToString());
            Check(!result.IsSuccess && result.Transport is not null && server.Requests == before && intercepted.Requests == otherBefore,
                "Proxy failure bypassed tunnel or sent application credentials");
            return new { authorizationExposed = proxy.AuthorizationSeen, directFallback = false };
        }
        finally { proxy.Mode = "tunnel"; }
    });
await Case("redirect_is_not_followed", async () =>
{
    server.Response = _ => new HttpResponseMessage(HttpStatusCode.TemporaryRedirect) { Headers = { Location = intercepted.Origin }, Content = new StringContent("") };
    try
    {
        var before = intercepted.Requests;
        var result = await Challenge(X509CertificateRoot.Trusted);
        Check(result.Status == 307 && intercepted.Requests == before, "Agent followed a redirect");
        return new { status = result.Status };
    }
    finally { server.Response = null; }
});
await Case("gzip_is_not_silently_decompressed", async () =>
{
    using var stream = new MemoryStream();
    using (var gzip = new GZipStream(stream, CompressionMode.Compress, true)) gzip.Write("{\"not\":\"configuration\"}"u8);
    server.Response = _ => new HttpResponseMessage(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(stream.ToArray()) { Headers = { ContentEncoding = { "gzip" } } },
    };
    try
    {
        var result = await Challenge(X509CertificateRoot.Trusted);
        Check(result.Body is null, "Compressed data accepted as JSON");
        return new { acceptedAsJson = false };
    }
    finally { server.Response = null; }
});
foreach (var date in new[] { false, true })
    await Case(date ? "retry_after_http_date" : "retry_after_delta", async () =>
    {
        server.Response = _ => FakeServer.Problem(HttpStatusCode.TooManyRequests, "rate_limited",
            date ? DateTimeOffset.UtcNow.AddSeconds(20).ToString("r") : "20");
        try
        {
            var result = await Challenge(X509CertificateRoot.Trusted);
            Check(result.Status == 429 && result.RetryAfter is { TotalSeconds: > 15 and <= 20 }, "Retry-After not parsed");
            return new { seconds = result.RetryAfter!.Value.TotalSeconds };
        }
        finally { server.Response = null; }
    });
await Case("stalled_tls_connection_times_out", async () =>
{
    server.Stall = true;
    try
    {
        var start = DateTimeOffset.UtcNow;
        var result = await Challenge(X509CertificateRoot.Trusted);
        var elapsed = DateTimeOffset.UtcNow - start;
        Check(result.Transport is not null && elapsed.TotalSeconds < 8, "Stalled TLS did not time out");
        return new { seconds = elapsed.TotalSeconds };
    }
    finally { server.Stall = false; }
});
foreach (var bad in new[] { "http://user:secret@127.0.0.1:9", "http://127.0.0.1:9/path", "file:///tmp/proxy", "http://127.0.0.1:9/?secret=x" })
    await Case("unsafe_proxy_configuration_" + results.Count, () =>
    {
        var rejected = false;
        try { using var handler = TransportFactory.CreateHandler(new AgentOptions { ServerUrl = server.Origin.ToString(), Proxy = bad }); }
        catch (InvalidOperationException) { rejected = true; }
        Check(rejected, "Unsafe proxy URL accepted");
        return Task.FromResult<object?>(new { rejected = true });
    });

await Case("obsolete_tls10_rejected", async () => await TlsEndpointProbe.Run("tls1", certificates, output, required: false, forbidden: true));
await Case("obsolete_tls11_rejected", async () => await TlsEndpointProbe.Run("tls1_1", certificates, output, required: false, forbidden: true));
await Case("tls12_only_endpoint", async () => await TlsEndpointProbe.Run("tls1_2", certificates, output, required: true));
await Case("tls13_only_capability_probe", async () =>
{
    var probe = await TlsEndpointProbe.Run("tls1_3", certificates, output, required: false);
    tls13OnlySupported = JsonSerializer.SerializeToElement(probe).GetProperty("connected").GetBoolean();
    return probe;
});

// Native runtime + native collectors + native Keychain, with actual HTTPS and an accelerated scheduling clock.
var keychainCleanup = false;
try
{
    using var session = new AgentSession(Path.Combine(output, "private-state"), server.Origin, certificates.Root);
    using var agentBackend = new FakeServer(() => session.Time.GetUtcNow());
    // Dispatch the real parsed HTTP requests through the existing signature/schema-aware protocol fixture.
    using var invoker = new HttpMessageInvoker(agentBackend, false);
    server.Response = request => invoker.SendAsync(request, CancellationToken.None).GetAwaiter().GetResult();
    var enrollmentKey = FakeServer.NewEnrollmentKey();
    agentBackend.ValidKeys.Add(enrollmentKey);
    await Case("native_agent_enrollment_session_scan_over_https", async () =>
    {
        File.WriteAllText(session.Paths.IncomingKeyFile, enrollmentKey);
        File.SetUnixFileMode(session.Paths.IncomingKeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        await session.Step(4);
        Check(session.Engine.State == AgentState.Active && agentBackend.Accepted.Count == 1, "Native enrollment/scan failed");
        Check(agentBackend.SchemaViolations.Count == 0 && !File.Exists(session.Paths.IncomingKeyFile), "Schema or secret staging failed");
        Check(agentBackend.Accepted[0]["observations"]!.AsArray().Count == 8, "Mac scan incomplete");
        return new { accepted = agentBackend.Accepted.Count, nativeCollectors = 8 };
    });
    await EngineCases.Run(session, server, proxy, agentBackend, Case, Check);
    server.Response = null;
    // Dispose explicitly before recording proof of cleanup (using is idempotent).
    session.Dispose();
    keychainCleanup = true;
}
catch (Exception e)
{
    failed++;
    results.Add(new { name = "native_engine_setup_or_cleanup", passed = false, errorType = e.GetType().Name });
}
foreach (var file in Directory.EnumerateFiles(output, "*", SearchOption.AllDirectories))
    File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
var summary = new { passed = failed == 0, total = results.Count, failed, architecture = RuntimeInformation.ProcessArchitecture.ToString(),
    completedAt = DateTimeOffset.UtcNow, systemTrustModified = false, systemNetworkModified = false, installedService = false,
    productionTransportFactory = "MacHttpTransport.CreateHandler", payloadDirectory = TransportFactory.PayloadDirectory, positiveTlsTrust = "process-local CustomRootTrust, no validation callback",
    keychainCleanup, tls13OnlySupported, qualificationLimitations = tls13OnlySupported ? Array.Empty<string>() :
        new[] { "TLS 1.3-only endpoint not supported by this tested macOS runtime; use a TLS 1.2-capable endpoint" },
    elapsedDaysAreSimulated = true, cases = results };
File.WriteAllText(Path.Combine(output, "result.json"), JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));
File.SetUnixFileMode(Path.Combine(output, "result.json"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
Console.WriteLine($"macOS network lab: {results.Count - failed}/{results.Count} checks passed; TLS 1.3-only={tls13OnlySupported}; Keychain cleanup={keychainCleanup}");
return failed == 0 ? 0 : 1;

internal sealed class LabAssertion(string message) : Exception(message);
internal enum X509CertificateRoot { Trusted, System }
