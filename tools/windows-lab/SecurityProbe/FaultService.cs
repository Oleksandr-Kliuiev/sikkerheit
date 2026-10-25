using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Management;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Tests;
using Sikkerheit.Agent.Windows;
using Sikkerheit.Contracts;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class FaultService
{
    internal static int Run(string root)
    {
        var profile = Program.Profile(root);
        var id = profile["identifier"]!.GetValue<string>();
        var service = "Sikkerheit.NativeComLab." + id;
        var paths = new AgentPaths(Path.Combine(root, "fault-data"));
        Directory.CreateDirectory(paths.DataDirectory);
        var database = new AgentDatabase(paths.Database);
        var state = new AgentStateStore(database);
        var keys = KeyStore(root);
        var secrets = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(root, "audit-canaries.private.json")))!;
        if (state.Get("deviceId") is null && !File.Exists(paths.IncomingKeyFile)) File.WriteAllText(paths.IncomingKeyFile, secrets["enrollmentKey"]!.GetValue<string>());
        var restart = File.Exists(Path.Combine(root, "fault-exit.json"));
        var collectors = StubCollectors.All();
        if (!restart)
            for (var i = 0; i < 3; i++) collectors[i] = new NativeHangCollector(collectors[i].CheckId, root, i + 1);
        var time = TimeProvider.System;
        var runner = new CollectorRunner(time);
        var schemas = new ContractSchemas();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [], ContentRootPath = AppContext.BaseDirectory });
        builder.Services.AddWindowsService(options => options.ServiceName = service);
        builder.Logging.AddEventLog(options => { options.SourceName = service; options.LogName = "Application"; });
        var api = new AgentApiClient(new HttpClient { BaseAddress = new Uri("http://127.0.0.1:" + profile["loopbackPort"]!.GetValue<int>()), Timeout = TimeSpan.FromSeconds(15) }, schemas);
        AgentEngine? engine = null;
        builder.Logging.AddProvider(new CriticalReceipt(root, () => engine!, runner, state));
        builder.Services.AddSingleton(sp => engine = new AgentEngine(new AgentServices(paths, state, new BatchBuffer(database, state),
            api, keys, new DpapiSecretProtector(), new FakeIdentity(), new FakeVolume(), collectors, runner, CollectorLimits.Default,
            new ScanBatchBuilder(schemas, sp.GetRequiredService<ILogger<ScanBatchBuilder>>()), new ConfigurationParser(schemas),
            new FakeProbe(DateTimeOffset.UtcNow.AddHours(-2)) { MachineName = "PC-NATIVE-COM-LAB" }, time, "0.3.3"), sp.GetRequiredService<ILogger<AgentEngine>>()));
        builder.Services.AddHostedService<AgentWorker>(); // Exact qualified production worker, including Environment.Exit(1).
        builder.Services.AddHostedService(sp => new RecoveryReceipt(root, sp.GetRequiredService<AgentEngine>(), runner, state, keys));
        builder.Build().Run();
        return 0;
    }

    internal static CngDeviceKeyStore KeyStore(string root) => (CngDeviceKeyStore)Activator.CreateInstance(typeof(CngDeviceKeyStore),
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null,
        ["Sikkerheit.NativeComLab." + Program.Profile(root)["identifier"]!.GetValue<string>()], System.Globalization.CultureInfo.InvariantCulture)!;

    internal static int CleanupKey(string root)
    {
        if (!File.Exists(Path.Combine(root, "fault-key-owned.flag"))) return 0;
        var key = KeyStore(root);
        key.Delete();
        using var remaining = key.Open();
        if (remaining is not null) throw new InvalidDataException("Owned fault key remains");
        Program.Save(root, "fault-key-cleanup", new { passed = true, keyAbsent = true });
        return 0;
    }

    internal static int ClaimKey(string root)
    {
        var name = "Sikkerheit.NativeComLab." + Program.Profile(root)["identifier"]!.GetValue<string>();
        foreach (var provider in new[] { new System.Security.Cryptography.CngProvider("Microsoft Platform Crypto Provider"),
                     System.Security.Cryptography.CngProvider.MicrosoftSoftwareKeyStorageProvider })
            if (System.Security.Cryptography.CngKey.Exists(name, provider, System.Security.Cryptography.CngKeyOpenOptions.MachineKey))
                throw new InvalidDataException("Existing GUID machine key refused");
        File.WriteAllText(Path.Combine(root, "fault-key-owned.flag"), Program.Profile(root)["identifier"]!.GetValue<string>());
        Program.Save(root, "fault-key-claimed", new { absentBeforeCreate = true, name });
        return 0;
    }

    private sealed class NativeHangCollector(string id, string root, int slot) : ICollector
    {
        public string CheckId => id;
        public string CollectorVersion => CollectorVersions.Current;
        public bool RequiresSta => slot == 1;
        public CollectorOutcome Collect(CollectionContext context)
        {
            if (slot == 1)
            {
                dynamic server = NativeCom.Connect(root);
                server.Block(slot);
            }
            else
            {
                var scope = new ManagementScope(@"\\.\root\cimv2");
                scope.Connect();
                var neverName = "SikkerheitNever_" + Program.Profile(root)["identifier"]!.GetValue<string>() + ".exe";
                using var watcher = new ManagementEventWatcher(scope,
                    new WqlEventQuery("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name='" + neverName + "'"),
                    new EventWatcherOptions { Timeout = TimeSpan.FromSeconds(180) });
                Program.Save(root, "wmi-entered-" + slot, new { slot, clientPid = Environment.ProcessId, at = DateTimeOffset.UtcNow,
                    nativeNamespaceConnected = true, waitSeconds = 180, noPermanentSubscription = true });
                using var unexpected = watcher.WaitForNextEvent(); // Native WMI event wait, longer than the real 30s collector budget.
            }
            throw new InvalidOperationException("The deliberately blocked native call unexpectedly returned");
        }
    }

    private sealed class RecoveryReceipt(string root, AgentEngine engine, CollectorRunner runner, AgentStateStore state, CngDeviceKeyStore keys) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            if (!File.Exists(Path.Combine(root, "fault-exit.json"))) return;
            await Task.Delay(1000, stoppingToken);
            using var key = keys.Open();
            Program.Save(root, "fault-recovered", new { pid = Environment.ProcessId, at = DateTimeOffset.UtcNow,
                serviceStarts = state.GetLong("serviceStarts"), lastCrashAt = state.Get("lastCrashAt"), abandoned = runner.AbandonedCount,
                shouldExit = engine.ShouldExit, deviceId = engine.DeviceId, keyThumbprint = key?.PublicKey.Thumbprint(), state = engine.State.ToString() });
        }
    }

    private sealed class CriticalReceipt(string root, Func<AgentEngine> engine, CollectorRunner runner, AgentStateStore state) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new Logger(root, engine, runner, state);
        public void Dispose() { }
        private sealed class Logger(string root, Func<AgentEngine> engine, CollectorRunner runner, AgentStateStore state) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState value) where TState : notnull => null;
            public bool IsEnabled(LogLevel level) => level == LogLevel.Critical;
            public void Log<TState>(LogLevel level, EventId eventId, TState value, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                if (level != LogLevel.Critical || !formatter(value, exception).StartsWith("Three collectors are abandoned", StringComparison.Ordinal)) return;
                Program.Save(root, "fault-exit", new { pid = Environment.ProcessId, at = DateTimeOffset.UtcNow,
                    abandoned = runner.AbandonedCount, shouldExit = engine().ShouldExit, serviceStarts = state.GetLong("serviceStarts"),
                    expectedExitCode = 1, productionWorkerSha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(typeof(AgentWorker).Assembly.Location))) });
            }
        }
    }
}
