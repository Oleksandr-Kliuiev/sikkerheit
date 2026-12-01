using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.NativeHostQualification;

internal static class Entry
{
    [DllImport("libc")] private static extern uint geteuid();
    public static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsLinux() || args.Length != 3 || args[0] is not ("migrate" or "run" or "prepare-restart" or "resume" or "prepare-early" or "resume-early" or "parser-cancel" or "parser-revoke" or "parser-lease" or "live"))
            return 2;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        try
        {
            PrivateMaterial.CheckFile(args[1]);
            var config = JsonSerializer.Deserialize<ProbeConfig>(await File.ReadAllTextAsync(args[1], timeout.Token), ApiJson.Options)!;
            if (args[0] == "migrate")
            {
                if (geteuid() != 0 || config.OwnerConnectionString is null) throw new InvalidOperationException("maintenance_identity_required");
                await new SchemaMigrator(NullLogger<SchemaMigrator>.Instance)
                    .MigrateAsync(config.OwnerConnectionString, "sikkerheit_app", timeout.Token);
                Console.WriteLine("{\"migrationPassed\":true}");
                return 0;
            }
            if (geteuid() != 60051 || config.OwnerConnectionString is not null)
                throw new InvalidOperationException("isolated_host_identity_required");
            Directory.CreateDirectory(args[2]);
            await using var driver = await NativeDriver.StartAsync(config, args[2], timeout.Token);
            await driver.ExecuteAsync(args[0], timeout.Token);
            return 0;
        }
        catch (Exception error)
        {
            // A private DB connection/key path must never appear in a failure message or core dump.
            Console.Error.WriteLine("native_host_probe_failed:" + (error is ProbeFailure ? error.Message : error.GetType().Name));
            return 1;
        }
    }
}

internal sealed record ProbeConfig(string AppConnectionString, string? OwnerConnectionString, string SocketPath,
    string KeyFile, string ImageId, string WorkDirectory, string? LiveDomain = null);
