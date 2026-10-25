using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;

namespace Sikkerheit.MacNetworkLab;

[SupportedOSPlatform("macos")]
internal sealed class AgentSession : IDisposable
{
    internal static string ApprovedLab
    {
        get
        {
            const string prefix = "no.vardahei.sikkerheit.lab.";
            var value = Environment.GetEnvironmentVariable("SIKKERHEIT_MAC_LAB_NAMESPACE")
                ?? prefix + "7b12a1903f494d8bb193fa6a94faed70";
            if (!value.StartsWith(prefix, StringComparison.Ordinal)
                || !Guid.TryParseExact(value[prefix.Length..], "N", out _))
                throw new InvalidOperationException("Invalid isolated Keychain laboratory namespace");
            return value;
        }
    }
    private readonly KeychainDeviceKeyStore _keys = new(ApprovedLab + ".device");
    private readonly KeychainSecretProtector _protector = new(ApprovedLab + ".enrollment");
    private readonly string _directory;
    private readonly Uri _origin;
    private readonly X509Certificate2 _root;
    private HttpClient? _http;
    private bool _ownsKeys;
    internal Clock Time { get; } = new();
    internal AgentEngine Engine { get; private set; } = null!;
    internal AgentStateStore State { get; private set; } = null!;
    internal BatchBuffer Buffer => Engine.Buffer;
    internal AgentPaths Paths => new(_directory, "enrollment.key.keychain");
    internal string? Proxy { get; set; }

    internal AgentSession(string directory, Uri origin, X509Certificate2 root)
    {
        using var existing = _keys.Open();
        if (existing is not null) throw new InvalidOperationException("Approved laboratory namespace already occupied");
        _directory = directory;
        _origin = origin;
        _root = root;
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Restart();
        _ownsKeys = true;
    }

    internal void Restart()
    {
        Engine?.Shutdown();
        _http?.Dispose();
        _http = Client(_origin, _root, Proxy);
        var database = new AgentDatabase(Paths.Database);
        State = new AgentStateStore(database);
        var identity = new MacIdentity(new MacCommands());
        Engine = new AgentEngine(new AgentServices(Paths, State, new BatchBuffer(database, State),
            new AgentApiClient(_http, new ContractSchemas()), _keys, _protector, identity, identity,
            MacCollectors.Create(new MacCommands()), new CollectorRunner(TimeProvider.System), CollectorLimits.Default,
            new ScanBatchBuilder(new ContractSchemas(), NullLogger<ScanBatchBuilder>.Instance),
            new ConfigurationParser(new ContractSchemas()), new LabProbe(Time), Time, "0.3.3", "macos"),
            NullLogger<AgentEngine>.Instance, new Random(1));
        Engine.Initialize();
    }

    internal async Task Step(int count = 1)
    {
        for (var i = 0; i < count; i++) await Engine.StepAsync(CancellationToken.None);
    }

    internal static HttpClient Client(Uri origin, X509Certificate2? laboratoryRoot = null, string? proxy = null)
    {
        var handler = TransportFactory.CreateHandler(new AgentOptions { ServerUrl = origin.ToString(), Proxy = proxy });
        if (proxy is null) handler.UseProxy = false; // Isolate the lab from the owner's current system/environment proxy.
        if (laboratoryRoot is not null)
        {
            // Laboratory assembly only. Normal chain/name/expiry validation, no accept-all callback or OS trust change.
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck,
                CustomTrustStore = { laboratoryRoot },
            };
        }
        return new HttpClient(handler) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(3) };
    }

    public void Dispose()
    {
        Engine.Shutdown();
        _http?.Dispose();
        if (_ownsKeys)
        {
            _keys.Delete();
            _protector.DeleteSecrets();
            using var absent = _keys.Open();
            if (absent is not null) throw new InvalidOperationException("Laboratory key cleanup failed");
            _ownsKeys = false;
        }
    }
}

internal sealed class Clock : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => _now;
    internal void Advance(TimeSpan time) => _now += time;
}

internal sealed class LabProbe(Clock time) : ISystemProbe
{
    public string MachineName => "Sikkerheit-Mac-network-lab";
    public long WorkingSetMb => 40;
    public long CpuSeconds => 1;
    public DateTimeOffset BootTime => time.GetUtcNow().AddHours(-2);
}
