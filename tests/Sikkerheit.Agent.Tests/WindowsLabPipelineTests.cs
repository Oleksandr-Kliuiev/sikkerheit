using System.Net;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Collectors.Windows;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Windows;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

/// <summary>Real native engine and TLS transport, with separate SQLite/CNG/DPAPI and no installed-service changes.</summary>
public sealed class WindowsLabPipelineTests
{
    public static bool Enabled => WindowsLabEvidenceTests.Enabled
        && File.Exists(Path.Combine(Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_LAB_DIRECTORY")!, "connection.json"));

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit LocalSystem pipeline lab with a local backend only")]
    [SupportedOSPlatform("windows")]
    public async Task Native_engine_restarts_after_a_lost_receipt_and_delivers_two_scans_without_changing_its_identity()
    {
        Assert.Equal("S-1-5-18", WindowsIdentity.GetCurrent().User!.Value);
        var root = Path.GetFullPath(Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_LAB_DIRECTORY")!);
        Assert.StartsWith(@"C:\ProgramData\SikkerheitLabAccess\pipeline-", root, StringComparison.OrdinalIgnoreCase);
        using var configuration = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(root, "connection.json"), TestContext.Current.CancellationToken));
        var url = new Uri(configuration.RootElement.GetProperty("serverUrl").GetString()!);
        Assert.Equal("https", url.Scheme);
        Assert.Equal("192.168.32.1", url.Host);
        Assert.Equal(55463, url.Port);
        using var ca = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(root, "lab-ca.cer"));
        Assert.Equal(configuration.RootElement.GetProperty("caSha256").GetString(),
            Convert.ToHexStringLower(SHA256.HashData(ca.RawData)));
        var data = Path.Combine(root, "runtime-data");
        Assert.False(Directory.Exists(data));
        Directory.CreateDirectory(data);
        var paths = new AgentPaths(data);
        File.Move(Path.Combine(root, "enrollment.key"), paths.IncomingKeyFile);
        var keyName = "Sikkerheit.Agent.Lab.Pipeline." + Guid.NewGuid().ToString("N");
        var keys = new CngDeviceKeyStore(keyName);
        var schemas = new ContractSchemas();
        var readers = WindowsReaderFactory.Create();
        var state = new AgentStateStore(new AgentDatabase(paths.Database));
        using var transport = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None, UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    if (certificate is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
                    using var leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(ca);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                    return chain.Build(leaf);
                },
            },
        };
        using var capture = new CaptureTransport(transport, root, url);
        using var client = new HttpClient(capture) { BaseAddress = url, Timeout = TimeSpan.FromSeconds(90) };
        AgentEngine NewEngine() => new(new AgentServices(paths, state,
            new BatchBuffer(new AgentDatabase(paths.Database), state), new AgentApiClient(client, schemas), keys,
            new DpapiSecretProtector(), readers.MachineIdentity, readers.OsVolume, CollectorSet.Create(readers, WindowsEventFacts.Read),
            new CollectorRunner(), CollectorLimits.Default,
            new ScanBatchBuilder(schemas, NullLogger<ScanBatchBuilder>.Instance), new ConfigurationParser(schemas),
            new ProcessProbe(TimeProvider.System), TimeProvider.System, "0.3.3"), NullLogger<AgentEngine>.Instance);
        AgentEngine? engine = null;
        try
        {
            engine = NewEngine(); engine.Initialize();
            string? installation = null, device = null, publicKey = null;
            var restarted = false;
            var deadline = DateTimeOffset.UtcNow.AddMinutes(7);
            while (DateTimeOffset.UtcNow < deadline)
            {
                // Only the lab check-in cadence is accelerated. OS time, collector facts and scan timestamps are real.
                state.Set(StateKeys.LastCheckInAt, null);
                await engine.StepAsync(TestContext.Current.CancellationToken);
                if (engine.DeviceId is not null && device is null)
                {
                    device = engine.DeviceId;
                    installation = await File.ReadAllTextAsync(paths.InstallationIdFile, TestContext.Current.CancellationToken);
                    using var key = keys.Open();
                    publicKey = JsonSerializer.Serialize(key!.PublicKey);
                    await SaveAsync(root, "agent-ready", new { deviceId = device, manualScanRequired = true });
                }
                if (capture.LostReceipt && !restarted)
                {
                    Assert.Equal(1, engine.Buffer.Count);
                    engine.Shutdown();
                    engine = NewEngine(); engine.Initialize();
                    Assert.Equal(1, engine.Buffer.Count);
                    Assert.Equal(device, engine.DeviceId);
                    Assert.Equal(installation, await File.ReadAllTextAsync(paths.InstallationIdFile, TestContext.Current.CancellationToken));
                    using var key = keys.Open();
                    Assert.Equal(publicKey, JsonSerializer.Serialize(key!.PublicKey));
                    restarted = true;
                    await SaveAsync(root, "agent-restarted", new { queuePreserved = true, identityPreserved = true });
                }
                if (restarted && capture.SuccessfulReceipts == 1 && engine.Buffer.Count == 0
                    && !File.Exists(Path.Combine(root, "first-drained.json")))
                    await SaveAsync(root, "first-drained", new { requestSecondScan = true });
                if (restarted && capture.SuccessfulReceipts >= 2 && engine.Buffer.Count == 0) break;
                await Task.Delay(1000, TestContext.Current.CancellationToken);
            }
            Assert.True(restarted);
            Assert.Equal(0, engine.Buffer.Count);
            Assert.Equal(2, state.GetLong(StateKeys.LastAssignedSequence));
            Assert.Equal(2, capture.SuccessfulReceipts);
            Assert.Equal(3, capture.Scans.Count);
            Assert.Equal(capture.Scans[0].Hash, capture.Scans[1].Hash);
            Assert.True(capture.Scans[1].Duplicate);
            Assert.NotEqual(capture.Scans[1].Hash, capture.Scans[2].Hash);
            var protector = new DpapiSecretProtector();
            var plaintext = protector.Unprotect(await File.ReadAllBytesAsync(paths.ProtectedKeyFile, TestContext.Current.CancellationToken));
            Assert.True(EnrollmentKeyFormat.IsValid(System.Text.Encoding.UTF8.GetString(plaintext)));
            CryptographicOperations.ZeroMemory(plaintext);
            await SaveAsync(root, "native-pipeline", new
            {
                passed = true, nativeEngine = true, realTls = true, customRootOnlyInLabProcess = true,
                installedServiceChanged = false, certificateStoreChanged = false,
                isolatedCngKeyName = keyName, deviceId = device, uniqueScans = 2, lostReceipt = true,
                restartQueueIdentityAndDpapiPreserved = true, identicalRetry = true,
                bufferEmpty = true, scanReceipts = capture.Scans, scanScheduleAccelerated = true,
                realSevenDayObservation = false, microsoftRequests = false,
            });
        }
        finally
        {
            engine?.Shutdown();
            keys.Delete();
            Assert.Null(keys.Open());
            Directory.Delete(data, recursive: true);
        }
    }

    private static async Task SaveAsync(string root, string name, object value)
    {
        await using var file = new FileStream(Path.Combine(root, name + ".json"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await JsonSerializer.SerializeAsync(file, value, cancellationToken: TestContext.Current.CancellationToken);
    }

    private sealed record Scan(string Hash, bool Duplicate);
    private sealed class CaptureTransport(HttpMessageHandler inner, string root, Uri origin) : DelegatingHandler(inner)
    {
        public bool LostReceipt { get; private set; }
        public int SuccessfulReceipts { get; private set; }
        public List<Scan> Scans { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(origin.Authority, request.RequestUri!.Authority);
            Assert.Equal("https", request.RequestUri.Scheme);
            var scan = request.RequestUri.AbsolutePath == "/api/v1/agent/scans";
            var bytes = scan ? await request.Content!.ReadAsByteArrayAsync(ct) : null;
            var response = await base.SendAsync(request, ct);
            if (scan && response.IsSuccessStatusCode)
            {
                using var receipt = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
                var hash = Convert.ToHexStringLower(SHA256.HashData(bytes!));
                Scans.Add(new(hash, receipt.RootElement.GetProperty("duplicate").GetBoolean()));
                await File.WriteAllBytesAsync(Path.Combine(root, "scan-" + Scans.Count + ".private.json"), bytes!, ct);
                if (!LostReceipt)
                {
                    LostReceipt = true; response.Dispose();
                    throw new HttpRequestException("Local lab simulates a lost response after the real server committed");
                }
                SuccessfulReceipts++;
            }
            return response;
        }
    }
}
