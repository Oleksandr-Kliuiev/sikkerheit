using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.MacOS;

[SupportedOSPlatform("macos")]
internal static class MacAgentHost
{
    internal static int Run(string[] args)
    {
        if (!OperatingSystem.IsMacOSVersionAtLeast(14) || RuntimeInformation.OSArchitecture != RuntimeInformation.ProcessArchitecture
            || RuntimeInformation.ProcessArchitecture is not (Architecture.Arm64 or Architecture.X64))
        {
            Console.Error.WriteLine("Use native osx-arm64/osx-x64 on macOS 14 or newer.");
            return 2;
        }
        try
        {
            if (args.Length == 2 && args[0] == "--collect") return CollectAsync(args[1]).GetAwaiter().GetResult();
            if (args.Length == 4 && args[0] == "--system-keychain-lifecycle") return KeychainLifecycleLab.Run(args[1], args[2], args[3]);
            if (args.Length == 2 && args[0] == "--system-keychain-self-test") return KeychainLab.Run(args[1], systemKeychain: true);
            if (args.Length == 2 && args[0] == "--keychain-self-test") return KeychainLab.Run(args[1]);
            if (args.Length != 0) throw new InvalidOperationException("Use --collect <new private file> or launchd service configuration");
            var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { ContentRootPath = AppContext.BaseDirectory });
            MacAgentConfiguration.AddPackageAndOperatorSettings(builder.Configuration);
            builder.Configuration.AddEnvironmentVariables("SIKKERHEIT_");
            var options = builder.Configuration.GetSection(AgentOptions.Section).Get<AgentOptions>() ?? new AgentOptions();
            options.DataDirectory = MacDataDirectory.SystemPath;
            using var http = MacHttpTransport.CreateClient(options);
            MacDataDirectory.Prepare(options.DataDirectory);
            using var instance = new FileStream(Path.Combine(options.DataDirectory, ".service.lock"),
                FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var paths = new AgentPaths(options.DataDirectory, "enrollment.key.keychain");
            var db = new AgentDatabase(paths.Database);
            var state = new AgentStateStore(db);
            var schemas = new ContractSchemas();
            var commands = new MacCommands();
            var identity = new MacIdentity(commands);
            var time = TimeProvider.System;

            builder.Services.AddSingleton(sp => new AgentEngine(new AgentServices(paths, state, new BatchBuffer(db, state),
                new AgentApiClient(http, schemas), new KeychainDeviceKeyStore(systemKeychain: true), new KeychainSecretProtector(systemKeychain: true), identity, identity,
                MacCollectors.Create(commands), new CollectorRunner(time), CollectorLimits.Default,
                new ScanBatchBuilder(schemas, sp.GetRequiredService<ILogger<ScanBatchBuilder>>()), new ConfigurationParser(schemas),
                new ProcessProbe(time), time, AgentVersion(), AgentPlatforms.MacOS),
                sp.GetRequiredService<ILogger<AgentEngine>>()));
            builder.Services.AddHostedService<AgentWorker>();
            builder.Services.AddSingleton<Sikkerheit.Agent.Status.ILocalStatusPublisher>(sp => new PosixStatusPublisher(options.PublicStatusEnabled, sp.GetRequiredService<ILogger<PosixStatusPublisher>>()));
            using var host = builder.Build();
            using var verificationSignal = MacVerificationSignal.Register(() =>
                host.Services.GetRequiredService<AgentEngine>().RequestLocalVerification());
            host.Run();
            return 0;
        }
        catch (Exception)
        {
            // No command output, configuration, tokens or provider errors in the bootstrap boundary.
            Console.Error.WriteLine("macOS agent stopped: check native architecture, root-owned configuration and Keychain access locally.");
            return 1;
        }
    }

    private static string AgentVersion()
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version!;
        return $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";
    }

    private static async Task<int> CollectAsync(string destination)
    {
        var now = DateTimeOffset.UtcNow;
        var collectors = MacCollectors.Create(new MacCommands());
        var items = await new CollectorRunner(TimeProvider.System).RunAsync(collectors,
            new CollectionContext(now, null, CancellationToken.None), CollectorLimits.Default);
        var config = new AgentConfiguration(1, 1, AgentPlatforms.Checks(AgentPlatforms.MacOS).ToArray(),
            24, 4, 0, 262144, 104857600, 7, 0, null, "0.1.0", null, now);
        var batch = new ScanBatchBuilder(new ContractSchemas(), NullLogger<ScanBatchBuilder>.Instance)
            .Build(config, items, null, new string('0', 64), AgentVersion(), 1, now, DateTimeOffset.UtcNow, null)
            ?? throw new InvalidDataException("Collected batch failed the contract");
        var path = Path.GetFullPath(destination);
        for (var folder = new FileInfo(path).Directory; folder is not null; folder = folder.Parent)
            if (folder.LinkTarget is not null) throw new InvalidOperationException("Symlink output");
        await using var file = new FileStream(path, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
        await file.WriteAsync(batch.Body);
        Console.WriteLine(JsonSerializer.Serialize(new { platform = "macos", schemaValid = true, registered = false,
            networkRequests = 0, keychainModified = false, collected = items.Count(i => i.Outcome.IsCollected),
            unavailable = items.Count(i => !i.Outcome.IsCollected) }));
        return 0;
    }
}
