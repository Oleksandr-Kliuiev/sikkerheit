using System.Net;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Windows;
using Sikkerheit.Contracts;
using Sikkerheit.MacNetworkLab;

namespace Sikkerheit.Agent.Tests;

/// <summary>Opt-in Windows SYSTEM lab. All requests stay on loopback; no service, trust, registry or cloud writes.</summary>
public sealed class WindowsLoopbackLabTests
{
    public static bool Enabled => WindowsLabEvidenceTests.Enabled;

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit LocalSystem loopback lab only")]
    [SupportedOSPlatform("windows")]
    public async Task Native_keys_registration_restart_queue_retry_after_and_proxy_recover_over_real_https()
    {
        Assert.Equal("S-1-5-18", WindowsIdentity.GetCurrent().User!.Value);
        var root = Path.GetFullPath(Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_LAB_DIRECTORY")!);
        Assert.StartsWith(@"C:\ProgramData\SikkerheitLabAccess\pipeline-", root, StringComparison.OrdinalIgnoreCase);
        var results = new List<object>();
        using var certificates = new Certificates();
        using var tls = new WindowsLabTlsCertificate(certificates.Valid);
        using var unusedBackend = new FakeServer(() => DateTimeOffset.UtcNow);
        await using var server = new LoopbackServer(tls.Certificate, unusedBackend);
        await using var proxy = new LoopbackProxy(server.Port, server.Port);
        proxy.Start();
        var session = new WindowsLoopbackSession(Path.Combine(root, "loopback-runtime"), server.Origin, certificates.Root);
        using var backend = new FakeServer(() => session.Time.GetUtcNow());
        using var invoker = new HttpMessageInvoker(backend, false);
        server.Response = request => invoker.SendAsync(request, CancellationToken.None).GetAwaiter().GetResult();
        var passed = false;
        try
        {
            using var probe = WindowsLoopbackSession.Client(server.Origin, certificates.Root);
            var challenge = await new AgentApiClient(probe, new ContractSchemas()).CreateChallengeAsync("enroll", null,
                TestContext.Current.CancellationToken);
            Assert.True(challenge.IsSuccess,
                $"Loopback TLS preflight status={challenge.Status}; client={challenge.Transport}; server={server.LastTransportFailure}");
            var enrollment = FakeServer.NewEnrollmentKey();
            backend.ValidKeys.Add(enrollment);
            await File.WriteAllTextAsync(session.Paths.IncomingKeyFile, enrollment, TestContext.Current.CancellationToken);
            await session.Step(4);
            Assert.Equal(AgentState.Active, session.Engine.State);
            Assert.Single(backend.Accepted);
            Assert.Equal(AgentPlatforms.Checks("windows").Count(), backend.Accepted[0]["observations"]!.AsArray().Count);
            Assert.False(File.Exists(session.Paths.IncomingKeyFile));
            var plaintext = new DpapiSecretProtector().Unprotect(await File.ReadAllBytesAsync(session.Paths.ProtectedKeyFile,
                TestContext.Current.CancellationToken));
            try { Assert.Equal(enrollment, System.Text.Encoding.UTF8.GetString(plaintext)); }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
            results.Add(new { name = "registration_native_collectors_dpapi", passed = true,
                nativeCollectors = AgentPlatforms.Checks("windows").Count(), keyProtection = session.VerifyNonExportableKey() });

            var device = session.Engine.DeviceId;
            var installation = await File.ReadAllTextAsync(session.Paths.InstallationIdFile, TestContext.Current.CancellationToken);
            using var keyBefore = session.Keys.Open();
            var publicKey = keyBefore!.PublicKey;
            server.Offline = true;
            session.Time.Advance(TimeSpan.FromHours(25)); await session.Step(3);
            Assert.True(session.Buffer.Count >= 1);
            var queued = session.Buffer.All().ToArray();
            var hashes = queued.Select(b => Convert.ToHexString(SHA256.HashData(b.Body))).ToArray();
            session.Restart();
            Assert.Equal(device, session.Engine.DeviceId);
            Assert.Equal(installation, await File.ReadAllTextAsync(session.Paths.InstallationIdFile, TestContext.Current.CancellationToken));
            using var keyAfter = session.Keys.Open();
            Assert.Equal(publicKey, keyAfter!.PublicKey);
            Assert.Equal(hashes, session.Buffer.All().Select(b => Convert.ToHexString(SHA256.HashData(b.Body))));
            server.Offline = false;
            session.Time.Advance(TimeSpan.FromHours(2)); await session.Step(10);
            Assert.Equal(0, session.Buffer.Count);
            Assert.All(queued, q => Assert.Contains(backend.Accepted, b => b["scanId"]!.GetValue<string>() == q.ScanId));
            results.Add(new { name = "offline_restart_sqlite_identity_and_key", passed = true, queued = queued.Length });

            const string scans = "/api/v1/agent/scans";
            var accepted = backend.Accepted.Count;
            server.LoseAfterProcessingPath = scans;
            session.Time.Advance(TimeSpan.FromHours(25)); await session.Step(2);
            Assert.Equal(accepted + 1, backend.Accepted.Count); Assert.Equal(1, session.Buffer.Count);
            var batch = session.Buffer.Oldest()!;
            session.Time.Advance(TimeSpan.FromMinutes(10)); await session.Step(4);
            var attempts = backend.Requests.Where(r => r.Path == scans && r.Json["scanId"]!.GetValue<string>() == batch.ScanId).ToArray();
            Assert.True(attempts.Length >= 2);
            Assert.All(attempts, r => Assert.Equal(batch.Body, r.Body));
            Assert.Equal(accepted + 1, backend.Accepted.Count); Assert.Equal(0, session.Buffer.Count);
            results.Add(new { name = "lost_receipt_identical_retry_accepted_once", passed = true, attempts = attempts.Length });

            backend.Script(scans, _ => FakeServer.Problem(HttpStatusCode.TooManyRequests, "rate_limited", "120"));
            session.Time.Advance(TimeSpan.FromHours(25)); await session.Step(2);
            Assert.Equal(AgentState.Backoff, session.Engine.State); Assert.Equal(1, session.Buffer.Count);
            var requests = server.Requests;
            session.Time.Advance(TimeSpan.FromSeconds(119)); await session.Step(3);
            Assert.Equal(requests, server.Requests);
            backend.ClearScripts(); session.Time.Advance(TimeSpan.FromSeconds(2)); await session.Step(4);
            Assert.Equal(0, session.Buffer.Count);
            results.Add(new { name = "retry_after_no_early_requests", passed = true, seconds = 120 });

            session.Proxy = proxy.Origin.ToString(); session.Restart();
            session.State.SetTime(StateKeys.LastCheckInAt, session.Time.GetUtcNow().AddHours(-5));
            session.Time.Advance(TimeSpan.FromHours(2)); await session.Step(10);
            Assert.True(proxy.Connects > 0);
            proxy.Mode = "auth"; requests = server.Requests;
            session.Time.Advance(TimeSpan.FromHours(25)); await session.Step(2);
            Assert.Equal(requests, server.Requests); Assert.True(session.Buffer.Count >= 1);
            proxy.Mode = "tunnel"; session.Time.Advance(TimeSpan.FromHours(2)); await session.Step(10);
            Assert.Equal(0, session.Buffer.Count); Assert.False(proxy.AuthorizationSeen);
            var sequences = backend.Accepted.Select(b => b["sequence"]!.GetValue<long>()).ToArray();
            Assert.Equal(sequences.Order(), sequences); Assert.Equal(sequences.Length, sequences.Distinct().Count());
            Assert.Empty(backend.SchemaViolations);
            results.Add(new { name = "proxy_407_queue_fifo_reconnect_no_direct_fallback", passed = true });

            // Exact production composition must reject this untrusted ephemeral CA before sending HTTP.
            var factory = typeof(AgentOptions).Assembly.GetType("AgentHost", true)!
                .GetMethod("CreateHttpClient", BindingFlags.NonPublic | BindingFlags.Static)!;
            using var production = (HttpClient)factory.Invoke(null, [new AgentOptions { ServerUrl = server.Origin.ToString() }])!;
            production.Timeout = TimeSpan.FromSeconds(8);
            requests = server.Requests;
            var denied = await new AgentApiClient(production, new ContractSchemas()).CreateChallengeAsync("enroll", null,
                TestContext.Current.CancellationToken);
            Assert.NotNull(denied.Transport); Assert.Equal(requests, server.Requests);
            results.Add(new { name = "production_factory_rejects_untrusted_ca", passed = true });
            passed = true;
        }
        finally
        {
            session.Dispose();
            tls.Dispose();
            using var absent = session.Keys.Open();
            await File.WriteAllTextAsync(Path.Combine(root, "loopback-result.json"), JsonSerializer.Serialize(new
            {
                passed, cases = results, cngKeyDeleted = absent is null,
                runtimeDirectoryDeleted = !Directory.Exists(session.Paths.DataDirectory),
                temporaryTlsKeyDeleted = tls.KeyFileDeleted,
                realHttps = true, settingsChanged = false, certificateStoreChanged = false,
                installedService = false, cloudRequests = false, elapsedHoursAreSimulated = true,
            }, new JsonSerializerOptions { WriteIndented = true }), TestContext.Current.CancellationToken);
        }
    }
}
