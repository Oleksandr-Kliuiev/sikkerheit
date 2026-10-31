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
using Sikkerheit.Agent.Collectors.Linux;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Linux;

[SupportedOSPlatform("linux")]
internal static class LinuxAgentHost
{
    internal static int Run(string[] args)
    {
        if (RuntimeInformation.ProcessArchitecture != RuntimeInformation.OSArchitecture
            || RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64)) return 2;
        try
        {
            if (args.Length == 2 && args[0] == "--collect") return Collect(args[1]).GetAwaiter().GetResult();
            if (args.Length != 0) throw new InvalidOperationException("Use a systemd service or --collect with a new private output");
            LinuxDataDirectory.Prepare();
            var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { ContentRootPath = AppContext.BaseDirectory });
            LinuxAgentConfiguration.AddPackageAndOperatorSettings(builder.Configuration);
            builder.Configuration.AddEnvironmentVariables("SIKKERHEIT_");
            var options = builder.Configuration.GetSection(AgentOptions.Section).Get<AgentOptions>() ?? new AgentOptions();
            options.DataDirectory = LinuxDataDirectory.SystemPath;
            using var http = LinuxHttpTransport.CreateClient(options);
            using var singleton = new FileStream(Path.Combine(options.DataDirectory, ".service.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var paths = new AgentPaths(options.DataDirectory, "enrollment.key.linux");
            var database = new AgentDatabase(paths.Database); var state = new AgentStateStore(database);
            var schemas = new ContractSchemas(); var system = new LinuxSystem(); var identity = new LinuxIdentity(system);
            var time = TimeProvider.System;
            builder.Services.AddSingleton(sp => new AgentEngine(new AgentServices(paths, state, new BatchBuffer(database, state),
                new AgentApiClient(http, schemas), new LinuxDeviceKeyStore(options.DataDirectory), new LinuxSecretProtector(options.DataDirectory),
                identity, identity, LinuxCollectors.Create(system), new CollectorRunner(time), CollectorLimits.Default,
                new ScanBatchBuilder(schemas, sp.GetRequiredService<ILogger<ScanBatchBuilder>>()), new ConfigurationParser(schemas),
                new ProcessProbe(time), time, Version(), AgentPlatforms.Linux), sp.GetRequiredService<ILogger<AgentEngine>>()));
            builder.Services.AddHostedService<AgentWorker>();
            builder.Services.AddSingleton<Sikkerheit.Agent.Status.ILocalStatusPublisher>(sp => new PosixStatusPublisher(options.PublicStatusEnabled, sp.GetRequiredService<ILogger<PosixStatusPublisher>>()));
            using var host = builder.Build(); host.Run(); return 0;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("Linux agent stopped: check native architecture, root ownership, private files and service configuration locally.");
            return 1;
        }
    }

    private static string Version()
    {
        var v = Assembly.GetExecutingAssembly().GetName().Version!;
        return $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
    }

    private static async Task<int> Collect(string destination)
    {
        var start = DateTimeOffset.UtcNow;
        var items = await new CollectorRunner(TimeProvider.System).RunAsync(LinuxCollectors.Create(new LinuxSystem()),
            new CollectionContext(start, null, CancellationToken.None), CollectorLimits.Default);
        var configuration = new AgentConfiguration(2, 1, AgentPlatforms.Checks(AgentPlatforms.Linux).ToArray(),
            24, 4, 0, 262144, 104857600, 7, 0, null, "0.1.0", null, start, []);
        var batch = new ScanBatchBuilder(new ContractSchemas(), NullLogger<ScanBatchBuilder>.Instance)
            .Build(configuration, items, null, new string('0', 64), Version(), 1, start, DateTimeOffset.UtcNow, null)
            ?? throw new InvalidDataException("Linux facts failed the contract");
        var path = Path.GetFullPath(destination);
        for (var folder = new FileInfo(path).Directory; folder is not null; folder = folder.Parent)
            if (folder.LinkTarget is not null) throw new IOException("Linked output refused");
        await using var output = new FileStream(path, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
        await output.WriteAsync(batch.Body);
        Console.WriteLine(JsonSerializer.Serialize(new { platform = "linux", schemaValid = true, registered = false, networkRequests = 0,
            keyStoreModified = false, collected = items.Count(i => i.Outcome.IsCollected), unavailable = items.Count(i => !i.Outcome.IsCollected) }));
        return 0;
    }
}
