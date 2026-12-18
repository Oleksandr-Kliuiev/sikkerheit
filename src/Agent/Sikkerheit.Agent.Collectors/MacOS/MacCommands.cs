using System.Diagnostics;
using System.Text;

namespace Sikkerheit.Agent.Collectors.MacOS;

public sealed record MacCommandResult(int ExitCode, string Output);

public interface IMacCommands
{
    MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments);

    MacCommandResult RunAsConsoleUser(int uid, string executable, CancellationToken cancellation, params string[] arguments) =>
        throw new CollectorException(ReasonCodes.Unsupported, "Console user reader unavailable");
}

/// <summary>Only fixed local read commands. No shell, privilege elevation, credentials or raw command logging.</summary>
public sealed class MacCommands : IMacCommands
{
    internal static bool IsAllowed(string executable, string[] arguments) => (executable, string.Join("\n", arguments)) switch
    {
        ("/usr/sbin/diskutil", "info\n-plist\n/") or
        ("/usr/sbin/system_profiler", "SPPowerDataType\n-json") or
        ("/usr/sbin/sysctl", "-n\nhw.memsize" or "-n\nhw.logicalcpu" or "-n\nhw.model") or
        ("/usr/bin/plutil", "-convert\nxml1\n-o\n-\n/Library/Preferences/com.apple.TimeMachine.plist" or
            "-convert\nxml1\n-o\n-\n/Library/Preferences/com.apple.SoftwareUpdate.plist") or
        ("/usr/bin/tmutil", "destinationinfo\n-X") or
        ("/usr/bin/fdesetup", "status") or
        ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate") or
        ("/usr/sbin/spctl", "--status") or ("/usr/bin/csrutil", "status") or
        ("/usr/bin/dscl", ".\n-read\n/Groups/admin\nGroupMembership") or
        ("/usr/bin/sw_vers", "-productVersion" or "-buildVersion") or
        ("/usr/sbin/ioreg", "-rd1\n-c\nIOPlatformExpertDevice") => true,
        ("/usr/bin/id", "-u") or ("/usr/bin/stat", "-f\n%u\n/dev/console") or
        ("/usr/sbin/sysadminctl", "-screenLock\nstatus") or ("/usr/bin/pmset", "-g\ncustom") or
        ("/usr/bin/defaults", "-currentHost\nread\ncom.apple.screensaver\nidleTime") or
        ("/usr/sbin/pkgutil", "--pkg-info-plist\ncom.apple.pkg.XProtectPlistConfigData" or
            "--pkg-info-plist\ncom.apple.pkg.XProtectPayloads") => true,
        ("/usr/bin/plutil", "-convert\nxml1\n-o\n-\n/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist" or
            "-convert\nxml1\n-o\n-\n/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist") => true,
        ("/usr/bin/defaults", "read\n/Library/Preferences/com.apple.SoftwareUpdate\nAutomaticCheckEnabled" or
            "read\n/Library/Preferences/com.apple.SoftwareUpdate\nAutomaticDownload" or
            "read\n/Library/Preferences/com.apple.SoftwareUpdate\nCriticalUpdateInstall" or
            "read\n/Library/Preferences/com.apple.SoftwareUpdate\nConfigDataInstall") => true,
        _ => false,
    };

    public MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments)
    {
        if (!OperatingSystem.IsMacOS() || arguments.Any(a => a.Contains('\n') || a.Contains('\r')) || !IsAllowed(executable, arguments)) throw new PlatformNotSupportedException();
        return RunAsync(executable, arguments, cancellation, executable == "/usr/sbin/sysadminctl").GetAwaiter().GetResult();
    }

    internal static bool IsConsoleReadAllowed(string executable, string[] arguments) =>
        !arguments.Any(a => a.Contains('\n') || a.Contains('\r')) && ((executable, string.Join("\n", arguments)) switch
        {
            ("/usr/sbin/sysadminctl", "-screenLock\nstatus") or
            ("/usr/bin/defaults", "-currentHost\nread\ncom.apple.screensaver\nidleTime") => true,
            _ => false,
        });

    public MacCommandResult RunAsConsoleUser(int uid, string executable, CancellationToken cancellation, params string[] arguments)
    {
        if (uid < 500 || !IsConsoleReadAllowed(executable, arguments))
            throw new CollectorException(ReasonCodes.Unsupported, "Invalid console read");
        var process = Run("/usr/bin/id", cancellation, "-u");
        var console = Run("/usr/bin/stat", cancellation, "-f", "%u", "/dev/console");
        if (process.ExitCode != 0 || console.ExitCode != 0 || !int.TryParse(console.Output, out var actual) || actual != uid)
            throw new CollectorException(ReasonCodes.Unsupported, "Console user changed");
        if (process.Output == uid.ToString(System.Globalization.CultureInfo.InvariantCulture)) return Run(executable, cancellation, arguments);
        if (process.Output != "0") throw new CollectorException(ReasonCodes.PermissionDenied, "Console read requires its user or root");
        // UID alone does not select the interactive user's bootstrap/audit session from a system daemon.
        // First adopt the user's context, then drop credentials. Both executables remain closed to the general API.
        return RunAsync("/bin/launchctl", ConsoleContextArguments(uid, executable, arguments), cancellation,
            executable == "/usr/sbin/sysadminctl").GetAwaiter().GetResult();
    }

    internal static string[] ConsoleContextArguments(int uid, string executable, string[] arguments)
    {
        if (uid < 500 || !IsConsoleReadAllowed(executable, arguments))
            throw new CollectorException(ReasonCodes.Unsupported, "Invalid console read");
        var target = uid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return ["asuser", target, "/usr/bin/sudo", "-n", "-H", "-u", "#" + target, "--", executable, .. arguments];
    }

    private static async Task<MacCommandResult> RunAsync(string executable, string[] arguments, CancellationToken cancellation, bool lockStatus)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        start.Environment["LC_ALL"] = "C";
        start.Environment["LANG"] = "C";
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
            var output = ReadAsync(process.StandardOutput, timeout.Token);
            var error = ReadAsync(process.StandardError, timeout.Token);
            await Task.WhenAll(output, error, process.WaitForExitAsync(timeout.Token)).ConfigureAwait(false);
            // Error output may contain local account names and configuration. It is never returned or logged.
            var text = await output.ConfigureAwait(false);
            if (lockStatus)
                text = MacSecurityFacts.LockOutput(string.IsNullOrWhiteSpace(text) ? await error.ConfigureAwait(false) : text);
            return new MacCommandResult(process.ExitCode, text);
        }
        catch (OperationCanceledException)
        {
            throw new CollectorException(ReasonCodes.CollectorTimeout, "macOS command timed out");
        }
        finally
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
        }
    }

    private static async Task<string> ReadAsync(StreamReader reader, CancellationToken cancellation)
    {
        var buffer = new char[2048];
        var result = new StringBuilder();
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), cancellation).ConfigureAwait(false)) > 0)
        {
            if (result.Length + count > 65536) throw new CollectorException(ReasonCodes.Unsupported, "macOS output limit exceeded");
            result.Append(buffer, 0, count);
        }
        return result.ToString().Trim();
    }
}
