using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sikkerheit.Agent.Collectors.Linux;

internal static partial class LinuxConfigurationFacts
{
    internal static CollectorOutcome Firewall(ILinuxSystem system, CancellationToken cancellation)
    {
        var ufw = system.Run("/usr/sbin/ufw", cancellation, "status");
        var firewalld = system.Run("/usr/bin/firewall-cmd", cancellation, "--state");
        var first = ufw.Output.Split('\n')[0].Trim();
        bool? a = ufw.ExitCode == 0 && first == "Status: active" ? true
            : ufw.ExitCode == 0 && first == "Status: inactive" ? false : null;
        bool? b = firewalld.ExitCode == 0 && firewalld.Output == "running" ? true
            : firewalld.ExitCode is 1 or 252 && firewalld.Output == "not running" ? false : null;
        if (a is null && b is null) return LinuxCollectors.Unavailable(ufw.PermissionDenied ? ufw : firewalld);
        return CollectorOutcome.Collected(new JsonObject { ["ufwEnabled"] = a, ["firewalldRunning"] = b,
            ["coverage"] = "managed_services_only" });
    }

    internal static CollectorOutcome Ssh(LinuxCommandResult result)
    {
        if (result.ExitCode != 0) return LinuxCollectors.Unavailable(result);
        var wanted = new HashSet<string>(StringComparer.Ordinal) { "permitrootlogin", "passwordauthentication",
            "pubkeyauthentication", "permitemptypasswords", "maxauthtries" };
        var fields = Fields(string.Join('\n', result.Output.Split('\n').Where(line => wanted.Contains(line.Split(' ', 2)[0]))), ' ');
        bool Flag(string key) => fields.TryGetValue(key, out var value) && value is "yes" or "no"
            ? value == "yes" : throw new CollectorException(ReasonCodes.Unsupported, "Unknown sshd flag");
        if (!fields.TryGetValue("permitrootlogin", out var root)) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        // OpenSSH still prints the historical synonym on some supported distributions.
        if (root == "without-password") root = "prohibit-password";
        if (root is not ("yes" or "no" or "prohibit-password" or "forced-commands-only"))
            return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        if (!fields.TryGetValue("maxauthtries", out var attempts) || !int.TryParse(attempts, NumberStyles.None,
            CultureInfo.InvariantCulture, out var count) || count is < 1 or > 100)
            return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["permitRootLogin"] = root,
            ["passwordAuthentication"] = Flag("passwordauthentication"), ["publicKeyAuthentication"] = Flag("pubkeyauthentication"),
            ["permitEmptyPasswords"] = Flag("permitemptypasswords"), ["maxAuthenticationTries"] = count,
            ["coverage"] = "global_defaults_only" });
    }

    internal static CollectorOutcome TimeSync(LinuxCommandResult result) => result.ExitCode != 0 ? LinuxCollectors.Unavailable(result)
        : result.Output is "yes" or "no" ? CollectorOutcome.Collected(new JsonObject { ["enabled"] = result.Output == "yes",
            ["source"] = "timedatectl_ntp_synchronized" }) : CollectorOutcome.Unavailable(ReasonCodes.Unsupported);

    internal static CollectorOutcome Updates(ILinuxSystem system, CancellationToken cancellation)
    {
        var result = system.Run("/usr/bin/apt-config", cancellation, "shell", "PERIODIC", "APT::Periodic::Enable",
            "UPDATE", "APT::Periodic::Update-Package-Lists", "UPGRADE", "APT::Periodic::Unattended-Upgrade");
        var config = new Dictionary<string, int>(StringComparer.Ordinal);
        if (result.ExitCode == 0)
            foreach (var line in result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var match = AptValue().Match(line);
                if (!match.Success || !int.TryParse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                    || n > 365 || !config.TryAdd(match.Groups[1].Value, n))
                    return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
            }
        var timer = Unit(system.Run("/usr/bin/systemctl", cancellation, "show", "apt-daily-upgrade.timer", "--property=LoadState,ActiveState,UnitFileState"));
        int? Value(string key) => config.TryGetValue(key, out var n) ? n : null;
        if (config.Count == 0 && timer.Active is null && timer.Enabled is null) return LinuxCollectors.Unavailable(result);
        return CollectorOutcome.Collected(new JsonObject { ["periodicEnabled"] = Value("PERIODIC") is { } p ? p != 0 : null,
            ["updatePackageListsDays"] = Value("UPDATE"), ["unattendedUpgradeDays"] = Value("UPGRADE"),
            ["upgradeTimerActive"] = timer.Active, ["upgradeTimerEnabled"] = timer.Enabled });
    }

    internal static CollectorOutcome Administrators(ILinuxSystem system, CancellationToken cancellation)
    {
        var users = new HashSet<string>(StringComparer.Ordinal); var present = new Dictionary<string, bool>();
        foreach (var name in new[] { "sudo", "wheel" })
        {
            var result = system.Run("/usr/bin/getent", cancellation, "group", name);
            if (result.ExitCode == 2 && result.Output.Length == 0) { present[name] = false; continue; }
            if (result.ExitCode != 0) return LinuxCollectors.Unavailable(result);
            var fields = result.Output.Split(':');
            if (fields.Length != 4 || fields[0] != name || !uint.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out _))
                return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
            present[name] = true;
            foreach (var user in fields[3].Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (!UserName().IsMatch(user)) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
                users.Add(user);
            }
        }
        if (users.Count > 1000) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["count"] = users.Count, ["membershipScope"] = "direct_sudo_wheel_members",
            ["sudoGroupPresent"] = present["sudo"], ["wheelGroupPresent"] = present["wheel"] });
    }

    internal static CollectorOutcome Audit(ILinuxSystem system, CancellationToken cancellation)
    {
        var result = system.Run("/usr/bin/systemd-analyze", cancellation, "cat-config", "systemd/journald.conf");
        var storage = "unknown";
        if (result.ExitCode == 0)
        {
            // The compiled systemd default varies by version; only explicit settings are reported.
            var section = "";
            foreach (var raw in result.Output.Split('\n'))
            {
                var line = raw.Trim(); if (line.StartsWith('#') || line.StartsWith(';') || line.Length == 0) continue;
                if (line.StartsWith('[')) { section = line; continue; }
                var separator = line.IndexOf('=');
                if (section != "[Journal]" || separator < 0 || line[..separator].Trim() != "Storage") continue;
                var value = line[(separator + 1)..].Trim();
                storage = value switch
                {
                    "persistent" or "volatile" or "auto" or "none" => value,
                    _ => "unknown"
                };
            }
        }
        var auditd = Unit(system.Run("/usr/bin/systemctl", cancellation, "show", "auditd.service", "--property=LoadState,ActiveState,UnitFileState"));
        return CollectorOutcome.Collected(new JsonObject { ["auditdRunning"] = auditd.Active, ["journalStorage"] = storage,
            ["persistentJournalDirectory"] = system.DirectoryExists("/var/log/journal"), ["coverage"] = "service_configuration" });
    }

    private static (bool? Active, bool? Enabled) Unit(LinuxCommandResult result)
    {
        if (result.ExitCode != 0) return (null, null);
        var f = Fields(result.Output, '=');
        if (!f.TryGetValue("LoadState", out var load) || load != "loaded") return (null, null);
        bool? active = f.GetValueOrDefault("ActiveState") switch { "active" => true, "inactive" or "failed" => false, _ => null };
        bool? enabled = f.GetValueOrDefault("UnitFileState") switch { "enabled" or "enabled-runtime" => true, "disabled" or "masked" => false, _ => null };
        return (active, enabled);
    }

    private static Dictionary<string, string> Fields(string output, char separator)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var n = line.IndexOf(separator);
            if (n <= 0 || !result.TryAdd(line[..n], line[(n + 1)..].Trim()))
                throw new CollectorException(ReasonCodes.Unsupported, "Ambiguous Linux command output");
        }
        return result;
    }

    [GeneratedRegex("^(PERIODIC|UPDATE|UPGRADE)='([0-9]+)'$", RegexOptions.CultureInvariant)] private static partial Regex AptValue();
    [GeneratedRegex(@"^[a-zA-Z0-9_.@\\$-]{1,255}$", RegexOptions.CultureInvariant)] private static partial Regex UserName();
}
