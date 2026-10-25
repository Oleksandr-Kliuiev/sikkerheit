using System.Diagnostics;
using System.Text;

namespace Sikkerheit.Agent.Collectors.Linux;

public sealed record LinuxCommandResult(int ExitCode, string Output, bool PermissionDenied = false);

public interface ILinuxSystem
{
    LinuxCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments);
    string? ReadText(string path);
    byte[]? ReadBytes(string path);
    bool DirectoryExists(string path);
    (long Total, long Free) RootDisk();
    string Architecture { get; }
}

/// <summary>Fixed read-only commands and files. No shell, user input, elevation or stderr disclosure.</summary>
public sealed class LinuxSystem : ILinuxSystem
{
    public string Architecture => System.Runtime.InteropServices.RuntimeInformation.OSArchitecture switch
    { System.Runtime.InteropServices.Architecture.X64 => "x64", System.Runtime.InteropServices.Architecture.Arm64 => "arm64", _ => "unknown" };

    internal static bool Allowed(string executable, string[] arguments) => !arguments.Any(a => a.Contains('\n') || a.Contains('\r'))
        && ((executable, string.Join('\n', arguments)) switch
        {
            ("/usr/bin/lsblk", "--json\n--paths\n--output\nNAME,TYPE,FSTYPE,MOUNTPOINTS") or
            ("/usr/sbin/ufw", "status") or ("/usr/bin/firewall-cmd", "--state") or
            ("/usr/sbin/sshd", "-T") or ("/usr/bin/timedatectl", "show\n--property=NTPSynchronized\n--value") or
            ("/usr/bin/systemd-analyze", "cat-config\nsystemd/journald.conf") or
            ("/usr/bin/getent", "group\nsudo" or "group\nwheel") or
            ("/usr/bin/systemctl", "show\napt-daily-upgrade.timer\n--property=LoadState,ActiveState,UnitFileState" or
                "show\nauditd.service\n--property=LoadState,ActiveState,UnitFileState") or
            ("/usr/bin/apt-config", "shell\nPERIODIC\nAPT::Periodic::Enable\nUPDATE\nAPT::Periodic::Update-Package-Lists\nUPGRADE\nAPT::Periodic::Unattended-Upgrade") => true,
            _ => false,
        });

    public LinuxCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments)
    {
        if (!OperatingSystem.IsLinux() || !Allowed(executable, arguments)) throw new PlatformNotSupportedException();
        if (!File.Exists(executable)) return new LinuxCommandResult(127, "");
        return Execute(executable, arguments, cancellation).GetAwaiter().GetResult();
    }

    private static async Task<LinuxCommandResult> Execute(string executable, string[] args, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        info.Environment["LANG"] = "C"; info.Environment["LC_ALL"] = "C";
        info.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = info };
        try
        {
            process.Start();
            var output = Read(process.StandardOutput, deadline.Token); var error = Read(process.StandardError, deadline.Token);
            await Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token)).ConfigureAwait(false);
            var message = await error.ConfigureAwait(false);
            return new LinuxCommandResult(process.ExitCode, (await output.ConfigureAwait(false)).Trim(),
                message.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
                || message.Contains("must be root", StringComparison.OrdinalIgnoreCase)
                || message.Contains("operation not permitted", StringComparison.OrdinalIgnoreCase)
                || message.Contains("need to be root", StringComparison.OrdinalIgnoreCase));
        }
        catch (OperationCanceledException) { throw new CollectorException(ReasonCodes.CollectorTimeout, "Linux command timed out"); }
        finally { try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } }
    }

    private static async Task<string> Read(StreamReader reader, CancellationToken cancellation)
    {
        var buffer = new char[2048]; var value = new StringBuilder(); int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), cancellation).ConfigureAwait(false)) != 0)
        {
            if (value.Length + count > 65536) throw new CollectorException(ReasonCodes.Unsupported, "Linux output limit");
            value.Append(buffer, 0, count);
        }
        return value.ToString();
    }

    internal static bool AllowedFile(string path) => path is "/etc/os-release" or "/etc/machine-id"
        or "/proc/sys/kernel/osrelease" or "/proc/sys/kernel/kptr_restrict" or "/proc/sys/kernel/dmesg_restrict"
        or "/proc/sys/kernel/yama/ptrace_scope" or "/proc/sys/fs/protected_hardlinks" or "/proc/sys/fs/protected_symlinks"
        or "/sys/module/apparmor/parameters/enabled" or "/sys/kernel/security/apparmor/profiles"
        or "/sys/fs/selinux/enforce" or "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

    public byte[]? ReadBytes(string path)
    {
        if (!OperatingSystem.IsLinux() || !AllowedFile(path)) throw new PlatformNotSupportedException();
        try
        {
            using var file = File.OpenRead(path); using var memory = new MemoryStream();
            var buffer = new byte[4096]; int count;
            while ((count = file.Read(buffer)) != 0)
            {
                if (memory.Length + count > 65536) throw new CollectorException(ReasonCodes.Unsupported, "Linux file output limit");
                memory.Write(buffer, 0, count);
            }
            return memory.ToArray();
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    public string? ReadText(string path) => ReadBytes(path) is { } bytes ? new UTF8Encoding(false, true).GetString(bytes).Trim() : null;

    public bool DirectoryExists(string path) => path is "/sys/firmware/efi" or "/var/log/journal"
        ? Directory.Exists(path) : throw new PlatformNotSupportedException();

    public (long Total, long Free) RootDisk()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var root = new DriveInfo("/"); return (root.TotalSize, root.AvailableFreeSpace);
    }
}
