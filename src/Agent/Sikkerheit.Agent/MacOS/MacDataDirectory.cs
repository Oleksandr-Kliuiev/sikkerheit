using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sikkerheit.Agent.MacOS;

[SupportedOSPlatform("macos")]
internal static class MacDataDirectory
{
    internal const string SystemPath = "/Library/Application Support/Sikkerheit/Agent/data";
    [DllImport("/usr/lib/libSystem.B.dylib")] private static extern uint geteuid();
    [DllImport("/usr/lib/libSystem.B.dylib")] private static extern uint umask(uint mask);

    internal static bool IsRoot => geteuid() == 0;

    internal static void Prepare(string path)
    {
        if (geteuid() != 0 || path != SystemPath) throw new InvalidOperationException("launchd agent requires root and its fixed system directory");
        umask(63); // 077 octal: SQLite WAL, state and installation identity are private from their first creation.
        for (var folder = new DirectoryInfo(path); folder is not null; folder = folder.Parent)
        {
            if (folder.LinkTarget is not null) throw new InvalidOperationException("Symlink in agent directory");
            if (folder.Exists && (Owner(folder.FullName) != "0" ||
                (File.GetUnixFileMode(folder.FullName) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0))
                throw new InvalidOperationException("Agent directory ancestry is not root-owned and protected");
        }
        Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        foreach (var item in new DirectoryInfo(path).EnumerateFileSystemInfos())
        {
            if (item.LinkTarget is not null || item is DirectoryInfo || Owner(item.FullName) != "0")
                throw new InvalidOperationException("Unexpected entry in agent data directory");
            File.SetUnixFileMode(item.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private static string Owner(string path)
    {
        var start = new ProcessStartInfo("/usr/bin/stat") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-f", "%u", path }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Cannot check agent directory owner");
        if (!process.WaitForExit(5000)) { process.Kill(); throw new InvalidOperationException("Owner check timed out"); }
        if (process.ExitCode != 0) throw new InvalidOperationException("Cannot check agent directory owner");
        return process.StandardOutput.ReadToEnd().Trim();
    }
}
