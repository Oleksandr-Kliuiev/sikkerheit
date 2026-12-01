using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sikkerheit.Agent.Collectors.Linux;

internal static partial class LinuxKernelFacts
{
    internal static CollectorOutcome SecureBoot(ILinuxSystem system)
    {
        if (!system.DirectoryExists("/sys/firmware/efi")) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var bytes = system.ReadBytes("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        if (bytes is not { Length: 5 } || bytes[4] > 1) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["enabled"] = bytes[4] == 1, ["source"] = "efi_variable" });
    }

    internal static CollectorOutcome SecurityModules(ILinuxSystem system)
    {
        bool? apparmor = system.ReadText("/sys/module/apparmor/parameters/enabled") switch { "Y" => true, "N" => false, _ => null };
        int? enforcing = null;
        if (system.ReadText("/sys/kernel/security/apparmor/profiles") is { } profiles)
        {
            var lines = profiles.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (lines.All(x => x.EndsWith(" (enforce)", StringComparison.Ordinal) || x.EndsWith(" (complain)", StringComparison.Ordinal)
                || x.EndsWith(" (kill)", StringComparison.Ordinal) || x.EndsWith(" (unconfined)", StringComparison.Ordinal)))
                enforcing = lines.Count(x => x.EndsWith(" (enforce)", StringComparison.Ordinal));
        }
        var selinux = system.ReadText("/sys/fs/selinux/enforce") switch { "1" => "enforcing", "0" => "permissive", _ => "unknown" };
        if (apparmor is null && enforcing is null && selinux == "unknown") return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["apparmorEnabled"] = apparmor,
            ["apparmorEnforcingProfiles"] = enforcing, ["selinuxMode"] = selinux });
    }

    internal static CollectorOutcome Hardening(ILinuxSystem system)
    {
        int? Number(string path, int max)
        {
            var text = system.ReadText(path);
            return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= 0 && n <= max ? n : null;
        }
        bool? Flag(string path) => Number(path, 1) is { } n ? n == 1 : null;
        var evidence = new JsonObject { ["kernelPointerRestriction"] = Number("/proc/sys/kernel/kptr_restrict", 2),
            ["dmesgRestricted"] = Flag("/proc/sys/kernel/dmesg_restrict"), ["ptraceScope"] = Number("/proc/sys/kernel/yama/ptrace_scope", 3),
            ["protectedHardlinks"] = Flag("/proc/sys/fs/protected_hardlinks"), ["protectedSymlinks"] = Flag("/proc/sys/fs/protected_symlinks") };
        return evidence.All(x => x.Value is null) ? CollectorOutcome.Unavailable(ReasonCodes.Unsupported) : CollectorOutcome.Collected(evidence);
    }

    internal static CollectorOutcome Inventory(ILinuxSystem system)
    {
        var text = system.ReadText("/etc/os-release");
        if (text is null) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in text.Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var split = line.IndexOf('='); if (split <= 0) continue;
            if (line[..split] is not ("ID" or "VERSION_ID")) continue;
            var value = line[(split + 1)..].Trim();
            if (value.Length >= 2 && (value[0] == '"' && value[^1] == '"' || value[0] == '\'' && value[^1] == '\'')) value = value[1..^1];
            if (!fields.TryAdd(line[..split], value)) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        }
        var id = fields.GetValueOrDefault("ID", ""); var version = fields.GetValueOrDefault("VERSION_ID", "");
        var kernel = system.ReadText("/proc/sys/kernel/osrelease") ?? "";
        if (!DistributionId().IsMatch(id) || version.Length > 32 || !VersionToken().IsMatch(version)
            || kernel.Length > 64 || !VersionToken().IsMatch(kernel) || system.Architecture is not ("x64" or "arm64"))
            return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["distributionId"] = id, ["versionId"] = version,
            ["kernelRelease"] = kernel, ["architecture"] = system.Architecture });
    }

    [GeneratedRegex(@"^[a-z0-9][a-z0-9._-]{0,31}$", RegexOptions.CultureInvariant)] private static partial Regex DistributionId();
    [GeneratedRegex(@"^[A-Za-z0-9.+_~-]+$", RegexOptions.CultureInvariant)] private static partial Regex VersionToken();
}
