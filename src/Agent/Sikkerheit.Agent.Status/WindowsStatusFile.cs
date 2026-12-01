using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Status;

/// <summary>One-way public health snapshot. MSI enables it; the service creates a new directory with a protected ACL.</summary>
[SupportedOSPlatform("windows")]
public static class WindowsStatusFile
{
    public static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sikkerheit.Agent.Status");
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private const string Name = "status.json";

    public static LocalAgentStatus? Read()
    {
        try
        {
            using var directory = OpenDirectory();
            using var handle = OpenFile(Path.Combine(DirectoryPath, Name), 0x80000000, 0x00200000);
            Verify(handle, false);
            using var stream = new FileStream(handle, FileAccess.Read);
            if (stream.Length is 0 or > LocalAgentStatus.MaximumBytes) return null;
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            return LocalAgentStatus.Decode(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or System.Text.Json.JsonException or System.Security.SecurityException)
        {
            return null;
        }
    }

    public static void Publish(LocalAgentStatus status)
    {
        if (!WindowsIdentity.GetCurrent().IsSystem) throw new UnauthorizedAccessException("SYSTEM required");
        // The installer never applies a readable ACL to an existing path/junction. Create with security atomically;
        // FileSystemAclExtensions.Create does nothing to an existing directory, which is verified by handle below.
        if (Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Sikkerheit\Agent", "PublicStatusEnabled", 0) is not int enabled || enabled != 1) return;
        var access = new DirectorySecurity();
        access.SetOwner(SystemSid); access.SetAccessRuleProtection(true, false);
        access.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        access.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(DirectoryPath).Create(access);
        var bytes = status.Encode();
        using var directory = OpenDirectory(); // no DELETE sharing: directory substitution is blocked during publication
        var temporary = Path.Combine(DirectoryPath, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var security = new FileSecurity();
            security.SetOwner(SystemSid);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, AccessControlType.Allow));
            using (var stream = new FileInfo(temporary).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.Read, 4096, FileOptions.WriteThrough, security))
            {
                Verify(stream.SafeFileHandle, false);
                stream.Write(bytes);
                stream.Flush(true);
            }
            // The destination is never opened for writing. A previous file or link is replaced, never followed.
            File.Move(temporary, Path.Combine(DirectoryPath, Name), true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    public static void Remove()
    {
        if (!WindowsIdentity.GetCurrent().IsSystem) throw new UnauthorizedAccessException("SYSTEM required");
        if (Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Sikkerheit\Agent", "PublicStatusEnabled", 0) is not int enabled || enabled != 1) return;
        if (!Directory.Exists(DirectoryPath)) return;
        using (var directory = OpenDirectory())
        {
            var path = Path.Combine(DirectoryPath, Name);
            if (File.Exists(path)) File.Delete(path);
        }
        // No recursive deletion: unexpected contents stop cleanup rather than traverse unknown data.
        Directory.Delete(DirectoryPath, false);
    }

    private static SafeFileHandle OpenDirectory()
    {
        var handle = OpenFile(DirectoryPath, 0x00020080, 0x02200000, 3);
        try { Verify(handle, true); return handle; }
        catch { handle.Dispose(); throw; }
    }

    private static SafeFileHandle OpenFile(string path, uint access, uint flags, uint share = 7)
    {
        var handle = CreateFile(path, access, share, IntPtr.Zero, 3, flags, IntPtr.Zero);
        if (handle.IsInvalid) { handle.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return handle;
    }

    private static void Verify(SafeFileHandle handle, bool directory)
    {
        if (!GetFileInformationByHandle(handle, out var info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if ((info.Attributes & 0x400) != 0 || ((info.Attributes & 0x10) != 0) != directory || (!directory && info.Links != 1))
            throw new IOException("Unexpected status file type or link");
        var error = GetSecurityInfo(handle, 1, 5, out _, out _, out _, out _, out var pointer);
        if (error != 0) throw new Win32Exception((int)error);
        try
        {
            var bytes = new byte[GetSecurityDescriptorLength(pointer)];
            Marshal.Copy(pointer, bytes, 0, bytes.Length);
            var descriptor = new RawSecurityDescriptor(bytes, 0);
            if (descriptor.Owner != SystemSid || !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) || descriptor.DiscretionaryAcl is null)
                throw new UnauthorizedAccessException("Untrusted status owner or DACL");
            var hasSystem = false;
            var hasReader = false;
            foreach (var item in descriptor.DiscretionaryAcl)
            {
                if (item is not CommonAce ace || ace.AceQualifier != AceQualifier.AccessAllowed)
                    throw new UnauthorizedAccessException("Unexpected status ACE");
                if (ace.SecurityIdentifier == SystemSid && (ace.AccessMask & (int)FileSystemRights.FullControl) == (int)FileSystemRights.FullControl)
                    hasSystem = true;
                else if (ace.SecurityIdentifier == UsersSid && (ace.AccessMask & ~(int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize)) == 0)
                    hasReader = true;
                else throw new UnauthorizedAccessException("Unexpected status access");
            }
            if (!hasSystem || !hasReader) throw new UnauthorizedAccessException("Missing status ACL");
        }
        finally { LocalFree(pointer); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint information, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
