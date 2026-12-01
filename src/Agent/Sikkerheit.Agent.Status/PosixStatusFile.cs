using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sikkerheit.Agent.Status;

/// <summary>Root-owned public health, separate from the agent's private data. All paths are opened without following links.</summary>
public static class PosixStatusFile
{
    public static string DirectoryPath => OperatingSystem.IsMacOS()
        ? "/Library/Application Support/Sikkerheit.Agent.Status" : "/run/sikkerheit-agent-status";
    public static uint EffectiveUid => geteuid();
    private static bool LinuxArm64 => RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
    private static int DirectoryFlag => OperatingSystem.IsMacOS() ? 0x100000 : LinuxArm64 ? 0x4000 : 0x10000;
    private static int NoFollow => OperatingSystem.IsMacOS() ? 0x100 : LinuxArm64 ? 0x8000 : 0x20000;
    private static int CloseOnExec => OperatingSystem.IsMacOS() ? 0x1000000 : 0x80000;
    private static int NonBlock => OperatingSystem.IsMacOS() ? 4 : 0x800;
    private const string Name = "status.json";

    public static LocalAgentStatus? Read()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux()) return null;
        try
        {
            using var directory = OpenDirectory(false);
            using var handle = Open(directory, Name, NoFollow | CloseOnExec | NonBlock);
            Verify(handle, false);
            using var stream = new FileStream(handle, FileAccess.Read);
            if (stream.Length is 0 or > LocalAgentStatus.MaximumBytes) return null;
            var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes);
            return LocalAgentStatus.Decode(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or System.Text.Json.JsonException or EntryPointNotFoundException or DllNotFoundException)
        { return null; }
    }

    public static void Publish(LocalAgentStatus status)
    {
        if ((!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux()) || EffectiveUid != 0)
            throw new UnauthorizedAccessException("Root publisher required");
        var bytes = status.Encode();
        using var directory = OpenDirectory(true);
        var temporary = "." + Guid.NewGuid().ToString("N") + ".tmp";
        var create = OperatingSystem.IsMacOS() ? 0x200 | 0x800 : 0x40 | 0x80;
        try
        {
            using (var handle = Open(directory, temporary, 1 | create | NoFollow | CloseOnExec, 0x180))
            {
                if (fchmod(handle, 0x1a4) != 0) Fail(); // new own file only, 0644
                Verify(handle, false);
                using var stream = new FileStream(handle, FileAccess.Write);
                stream.Write(bytes); stream.Flush(true);
            }
            if (renameat(directory, temporary, directory, Name) != 0) Fail();
        }
        finally { _ = unlinkat(directory, temporary, 0); }
    }

    private static SafeFileHandle OpenDirectory(bool create)
    {
        var fd = open("/", DirectoryFlag | NoFollow | CloseOnExec, 0);
        if (fd < 0) Fail();
        var current = new SafeFileHandle((IntPtr)fd, true);
        try
        {
            Verify(current, true);
            var parts = DirectoryPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            foreach (var (name, index) in parts.Select((name, index) => (name, index)))
            {
                var made = false;
                var next = openat(current, name, DirectoryFlag | NoFollow | CloseOnExec, 0);
                if (next < 0 && create && index == parts.Length - 1 && Marshal.GetLastPInvokeError() == 2)
                {
                    made = mkdirat(current, name, 0x1c0) == 0; // 0700 until the new directory is verified
                    next = openat(current, name, DirectoryFlag | NoFollow | CloseOnExec, 0);
                }
                if (next < 0) Fail();
                var child = new SafeFileHandle((IntPtr)next, true);
                try
                {
                    Verify(child, true);
                    if (made && fchmod(child, 0x1ed) != 0) Fail(); // new own directory only, 0755
                }
                catch { child.Dispose(); throw; }
                current.Dispose(); current = child;
            }
            return current;
        }
        catch { current.Dispose(); throw; }
    }

    private static SafeFileHandle Open(SafeFileHandle directory, string name, int flags, uint mode = 0)
    {
        var fd = openat(directory, name, flags, mode);
        if (fd < 0) Fail();
        return new SafeFileHandle((IntPtr)fd, true);
    }

    private static void Verify(SafeFileHandle handle, bool directory)
    {
        var memory = Marshal.AllocHGlobal(256);
        try
        {
            uint mode, uid; long links;
            if (OperatingSystem.IsMacOS())
            {
                if (MacFstat(handle, memory) != 0) Fail();
                mode = (ushort)Marshal.ReadInt16(memory, 4); uid = (uint)Marshal.ReadInt32(memory, 16);
                links = (ushort)Marshal.ReadInt16(memory, 6);
                VerifyMacAcl(handle);
            }
            else
            {
                if (statx(handle, "", 0x1000 | 0x800, 0x7ff, memory) != 0) Fail();
                mode = (ushort)Marshal.ReadInt16(memory, 28); uid = (uint)Marshal.ReadInt32(memory, 20);
                links = (uint)Marshal.ReadInt32(memory, 16);
            }
            if (uid != 0 || (mode & 0x12) != 0 || (mode & 0xf000) != (directory ? 0x4000 : 0x8000) || !directory && links != 1)
                throw new UnauthorizedAccessException("Untrusted public status path");
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    private static void VerifyMacAcl(SafeFileHandle handle)
    {
        var acl = acl_get_fd_np(handle, 0x100);
        if (acl == IntPtr.Zero) { if (Marshal.GetLastPInvokeError() == 2) return; Fail(); }
        try
        {
            var first = true;
            while (true)
            {
                var result = acl_get_entry(acl, first ? 0 : -1, out var entry); first = false;
                if (result != 0) { if (Marshal.GetLastPInvokeError() == 22) break; Fail(); }
                if (entry == IntPtr.Zero) break;
                if (acl_get_tag_type(entry, out var tag) != 0 || tag == 1)
                    throw new UnauthorizedAccessException("Extended allow ACL refused");
            }
        }
        finally { _ = acl_free(acl); }
    }

    private static void Fail() => throw new Win32Exception(Marshal.GetLastPInvokeError());
    [DllImport("libc", SetLastError = true)] private static extern int open(string path, int flags, uint mode);
    [DllImport("libc", SetLastError = true)] private static extern int openat(SafeFileHandle fd, string path, int flags, uint mode);
    [DllImport("libc", SetLastError = true)] private static extern int mkdirat(SafeFileHandle fd, string path, uint mode);
    [DllImport("libc", SetLastError = true)] private static extern int fchmod(SafeFileHandle fd, uint mode);
    [DllImport("libc", SetLastError = true)] private static extern int renameat(SafeFileHandle from, string source, SafeFileHandle to, string destination);
    [DllImport("libc", SetLastError = true)] private static extern int unlinkat(SafeFileHandle fd, string name, int flags);
    [DllImport("libc")] private static extern uint geteuid();
    [DllImport("libc", SetLastError = true)] private static extern int statx(SafeFileHandle fd, string path, int flags, uint mask, IntPtr buffer);
    [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "fstat64", SetLastError = true)] private static extern int MacFstat(SafeFileHandle fd, IntPtr buffer);
    [DllImport("libc", SetLastError = true)] private static extern IntPtr acl_get_fd_np(SafeFileHandle fd, int type);
    [DllImport("libc", SetLastError = true)] private static extern int acl_get_entry(IntPtr acl, int which, out IntPtr entry);
    [DllImport("libc", SetLastError = true)] private static extern int acl_get_tag_type(IntPtr entry, out int tag);
    [DllImport("libc")] private static extern int acl_free(IntPtr acl);
}
