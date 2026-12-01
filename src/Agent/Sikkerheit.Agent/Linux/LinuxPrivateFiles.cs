using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sikkerheit.Agent.Linux;

/// <summary>Software protection by the owning Unix account; the service always uses UID0 and mode0700/0600.</summary>
[SupportedOSPlatform("linux")]
public static class LinuxPrivateFiles
{
    [DllImport("libc.so.6")] private static extern uint geteuid();
    [DllImport("libc.so.6")] private static extern uint umask(uint mask);
    public static uint EffectiveUid => geteuid();
    public static void PrivateUmask() => umask(63);
    private const UnixFileMode DirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode FileModeBits = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    public static void CheckDirectory(string path)
    {
        var dir = new DirectoryInfo(path);
        if (!dir.Exists || dir.LinkTarget is not null || File.GetUnixFileMode(path) != DirectoryMode || Owner(path) != EffectiveUid)
            throw new IOException("Linux private directory is not protected");
    }

    public static void CheckFile(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.LinkTarget is not null || File.GetUnixFileMode(path) != FileModeBits || Owner(path) != EffectiveUid)
            throw new IOException("Linux private file is not protected");
    }

    public static byte[]? Read(string path, int limit)
    {
        CheckDirectory(Path.GetDirectoryName(path)!);
        if (!File.Exists(path))
        {
            if (new FileInfo(path).LinkTarget is not null) throw new IOException("Linked key refused");
            return null;
        }
        CheckFile(path);
        using var file = File.OpenRead(path);
        if (file.Length > limit) throw new IOException("Invalid Linux key size");
        var bytes = new byte[checked((int)file.Length)]; file.ReadExactly(bytes); return bytes;
    }

    public static void Create(string path, byte[] bytes)
    {
        CheckDirectory(Path.GetDirectoryName(path)!);
        using var file = new FileStream(path, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
            Share = FileShare.None, UnixCreateMode = FileModeBits });
        file.Write(bytes); file.Flush(flushToDisk: true);
        CheckFile(path);
    }

    public static void Delete(string path)
    {
        CheckDirectory(Path.GetDirectoryName(path)!);
        if (!File.Exists(path))
        {
            if (new FileInfo(path).LinkTarget is not null) throw new IOException("Linked key refused");
            return;
        }
        CheckFile(path);
        File.Delete(path);
    }

    public static uint Owner(string path)
    {
        var start = new ProcessStartInfo("/usr/bin/stat") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "--format=%u", "--", path }) start.ArgumentList.Add(a);
        using var process = Process.Start(start) ?? throw new IOException("Owner reader unavailable");
        if (!process.WaitForExit(5000)) { process.Kill(entireProcessTree: true); throw new IOException("Owner reader timeout"); }
        if (process.ExitCode != 0 || !uint.TryParse(process.StandardOutput.ReadToEnd().Trim(), out var owner))
            throw new IOException("Owner reader failed");
        return owner;
    }
}
