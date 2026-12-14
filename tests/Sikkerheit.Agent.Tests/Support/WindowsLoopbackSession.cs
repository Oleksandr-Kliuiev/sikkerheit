using System.Net;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

/// <summary>Explicit SYSTEM lab only: native Windows facts, isolated CNG/DPAPI/SQLite, loopback HTTPS.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsLoopbackSession : IDisposable
{
    private readonly string _directory;
    private readonly Uri _origin;
    private readonly X509Certificate2 _root;
    private HttpClient? _http;
    private bool _disposed;
    internal string KeyName { get; } = "Sikkerheit.Agent.Lab.Loopback." + Guid.NewGuid().ToString("N");
    internal CngDeviceKeyStore Keys { get; }
    internal LabClock Time { get; } = new();
    internal AgentEngine Engine { get; private set; } = null!;
    internal AgentStateStore State { get; private set; } = null!;
    internal BatchBuffer Buffer => Engine.Buffer;
    internal AgentPaths Paths => new(_directory);
    internal string? Proxy { get; set; }

    internal WindowsLoopbackSession(string directory, Uri origin, X509Certificate2 root)
    {
        if (!IPAddress.TryParse(origin.Host, out var ip) || !IPAddress.IsLoopback(ip) || origin.Scheme != "https")
            throw new InvalidOperationException("Loopback HTTPS required");
        _directory = directory; _origin = origin; _root = root;
        if (Directory.Exists(directory)) throw new InvalidOperationException("New lab directory required");
        DataDirectorySecurity.Restrict(directory);
        Keys = new CngDeviceKeyStore(KeyName);
        using var existing = Keys.Open();
        if (existing is not null) throw new InvalidOperationException("Existing lab key refused");
        try { Restart(); }
        catch { Dispose(); throw; }
    }

    internal static HttpClient Client(Uri origin, X509Certificate2? root, string? proxy = null)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None,
            UseProxy = proxy is not null, Proxy = proxy is null ? null : new WebProxy(proxy),
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        };
        // Only this laboratory handler trusts the ephemeral fixture CA. Chain/name/validity checks remain enabled.
        if (root is not null)
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust, CustomTrustStore = { root },
                RevocationMode = X509RevocationMode.NoCheck,
            };
        return new HttpClient(handler) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(8) };
    }

    internal void Restart()
    {
        Engine?.Shutdown(); _http?.Dispose();
        _http = Client(_origin, _root, Proxy);
        var database = new AgentDatabase(Paths.Database);
        State = new AgentStateStore(database);
        var readers = WindowsReaderFactory.Create();
        Engine = new AgentEngine(new AgentServices(Paths, State, new BatchBuffer(database, State),
            new AgentApiClient(_http, new ContractSchemas()), Keys, new DpapiSecretProtector(),
            readers.MachineIdentity, readers.OsVolume, CollectorSet.Create(readers, WindowsEventFacts.Read), new CollectorRunner(),
            CollectorLimits.Default, new ScanBatchBuilder(new ContractSchemas(), NullLogger<ScanBatchBuilder>.Instance),
            new ConfigurationParser(new ContractSchemas()), new LabProbe(Time), Time, "0.3.3"),
            NullLogger<AgentEngine>.Instance, new Random(1));
        Engine.Initialize();
    }

    internal async Task Step(int count = 1)
    {
        for (var i = 0; i < count; i++) await Engine.StepAsync(TestContext.Current.CancellationToken);
    }

    internal string VerifyNonExportableKey()
    {
        using var key = Keys.Open();
        Assert.NotNull(key);
        var provider = key.KeyProtection == "tpm" ? new CngProvider("Microsoft Platform Crypto Provider")
            : CngProvider.MicrosoftSoftwareKeyStorageProvider;
        using var native = CngKey.Open(KeyName, provider, CngKeyOpenOptions.MachineKey);
        Assert.Equal(CngExportPolicies.None, native.ExportPolicy);
        Assert.Throws<CryptographicException>(() => native.Export(CngKeyBlobFormat.EccPrivateBlob));
        return key.KeyProtection;
    }

    public void Dispose()
    {
        if (_disposed) return;
        try { Engine?.Shutdown(); _http?.Dispose(); }
        finally
        {
            Keys.Delete();
            using var absent = Keys.Open();
            Assert.Null(absent);
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
            _disposed = true;
        }
    }

    internal sealed class LabClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        internal void Advance(TimeSpan time) => _now += time;
    }

    private sealed class LabProbe(LabClock clock) : ISystemProbe
    {
        public string MachineName => "Sikkerheit-Windows-loopback-lab";
        public long WorkingSetMb => 40;
        public long CpuSeconds => 1;
        public DateTimeOffset BootTime => clock.GetUtcNow().AddHours(-2);
    }
}
