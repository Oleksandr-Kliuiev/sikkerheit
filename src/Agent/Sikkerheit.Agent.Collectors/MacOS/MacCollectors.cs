using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sikkerheit.Agent.Collectors.MacOS;

public static partial class MacCollectors
{
    public static IReadOnlyList<ICollector> Create(IMacCommands commands) =>
        Enumerable.Range(1, 16).Select(i => (ICollector)new MacCollector($"MAC-{i:000}", commands)).ToArray();

    private sealed class MacCollector(string id, IMacCommands commands) : CollectorBase(id)
    {
        public override CollectorOutcome Collect(CollectionContext context) => CheckId switch
        {
            "MAC-001" => Disk(),
            "MAC-002" => Boolean(commands.Run("/usr/bin/fdesetup", context.Cancellation, "status"),
                "FileVault is On.", "FileVault is Off."),
            "MAC-003" => Firewall(commands.Run("/usr/libexec/ApplicationFirewall/socketfilterfw", context.Cancellation, "--getglobalstate")),
            "MAC-004" => Boolean(commands.Run("/usr/sbin/spctl", context.Cancellation, "--status"), "assessments enabled", "assessments disabled"),
            "MAC-005" => Boolean(commands.Run("/usr/bin/csrutil", context.Cancellation, "status"),
                "System Integrity Protection status: enabled.", "System Integrity Protection status: disabled."),
            "MAC-006" => UpdateSettings(commands, context.Cancellation),
            "MAC-007" => Administrators(commands.Run("/usr/bin/dscl", context.Cancellation, ".", "-read", "/Groups/admin", "GroupMembership")),
            "MAC-008" => Inventory(commands, context.Cancellation),
            "MAC-009" => MacSecurityFacts.ScreenLock(commands, context.Cancellation),
            "MAC-010" => MacSecurityFacts.SecurityUpdates(commands, context.Cancellation),
            "MAC-011" => MacHealth.Storage(commands.Run("/usr/sbin/diskutil", context.Cancellation, "info", "-plist", "/")),
            "MAC-012" => MacHealth.Battery(commands.Run("/usr/sbin/system_profiler", context.Cancellation, "SPPowerDataType", "-json")),
            "MAC-013" => MacHealth.Backups(commands.Run("/usr/bin/plutil", context.Cancellation, "-convert", "xml1", "-o", "-",
                "/Library/Preferences/com.apple.TimeMachine.plist"),
                () => commands.Run("/usr/bin/tmutil", context.Cancellation, "destinationinfo", "-X")),
            "MAC-014" => MacApplications.Read(context.Cancellation),
            "MAC-015" => MacHealth.Updates(commands.Run("/usr/bin/plutil", context.Cancellation, "-convert", "xml1", "-o", "-",
                "/Library/Preferences/com.apple.SoftwareUpdate.plist")),
            "MAC-016" => MacHealth.Hardware(commands, context.Cancellation),
            _ => CollectorOutcome.Unavailable(ReasonCodes.Unsupported),
        };
    }

    internal static CollectorOutcome Boolean(MacCommandResult result, string on, string off)
    {
        // Unknown, transitional, custom, localized or denied output is not interpreted as enabled/disabled.
        return result.ExitCode == 0 && result.Output == on ? CollectorOutcome.Collected(new JsonObject { ["enabled"] = true })
            : result.ExitCode is 0 or 1 && result.Output == off ? CollectorOutcome.Collected(new JsonObject { ["enabled"] = false })
            : result.ExitCode != 0 ? CollectorOutcome.Unavailable(ReasonCodes.PermissionDenied)
            : CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
    }

    internal static CollectorOutcome Firewall(MacCommandResult result)
    {
        return Boolean(result, "Firewall is enabled. (State = 1)", "Firewall is disabled. (State = 0)");
    }

    private static CollectorOutcome Disk()
    {
        if (!OperatingSystem.IsMacOS()) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var disk = new DriveInfo("/");
        return CollectorOutcome.Collected(new JsonObject { ["totalBytes"] = disk.TotalSize, ["freeBytes"] = disk.AvailableFreeSpace });
    }

    private static CollectorOutcome UpdateSettings(IMacCommands commands, CancellationToken cancellation)
    {
        bool? Read(string key)
        {
            var result = commands.Run("/usr/bin/defaults", cancellation, "read", "/Library/Preferences/com.apple.SoftwareUpdate", key);
            return result.ExitCode == 0 && result.Output is "0" or "1" ? result.Output == "1" : null;
        }
        var check = Read("AutomaticCheckEnabled");
        var download = Read("AutomaticDownload");
        var critical = Read("CriticalUpdateInstall");
        return check is null && download is null && critical is null ? CollectorOutcome.Unavailable(ReasonCodes.Unsupported)
            : CollectorOutcome.Collected(new JsonObject { ["automaticCheckEnabled"] = check,
                ["automaticDownloadEnabled"] = download, ["criticalUpdateInstallEnabled"] = critical });
    }

    internal static CollectorOutcome Administrators(MacCommandResult result)
    {
        if (result.ExitCode != 0) return CollectorOutcome.Unavailable(ReasonCodes.PermissionDenied);
        const string prefix = "GroupMembership:";
        if (!result.Output.StartsWith(prefix, StringComparison.Ordinal)) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var members = result.Output[prefix.Length..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (members.Length > 100 || members.Any(m => !AccountName().IsMatch(m))) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        // Deliberately direct members only; nested groups/effective rights are not inferred. Names are not sent.
        return CollectorOutcome.Collected(new JsonObject { ["count"] = members.Distinct(StringComparer.Ordinal).Count(), ["membershipScope"] = "direct_members" });
    }

    [GeneratedRegex(@"^[a-zA-Z0-9_.-]{1,255}$")]
    private static partial Regex AccountName();

    private static CollectorOutcome Inventory(IMacCommands commands, CancellationToken cancellation)
    {
        var version = commands.Run("/usr/bin/sw_vers", cancellation, "-productVersion");
        var build = commands.Run("/usr/bin/sw_vers", cancellation, "-buildVersion");
        if (version.ExitCode != 0 || build.ExitCode != 0) return CollectorOutcome.Unavailable(ReasonCodes.TemporaryError);
        var arch = RuntimeInformation.OSArchitecture;
        if (arch is not (Architecture.Arm64 or Architecture.X64)) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["productVersion"] = version.Output,
            ["buildVersion"] = build.Output, ["architecture"] = arch == Architecture.Arm64 ? "arm64" : "x64" });
    }
}
