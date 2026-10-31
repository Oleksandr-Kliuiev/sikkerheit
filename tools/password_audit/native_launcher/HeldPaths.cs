using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sikkerheit.PasswordAudit.Launcher
{
    internal sealed class HeldFile : IDisposable
    {
        internal readonly string Path;
        internal readonly SafeFileHandle Handle;
        internal readonly FileStream Stream;

        internal HeldFile(string path, SafeFileHandle handle)
        {
            Path = path;
            Handle = handle;
            Stream = new FileStream(handle, FileAccess.Read);
        }

        internal byte[] Bytes(int maximum)
        {
            Guard.Check(Stream.Length >= 0 && Stream.Length <= maximum);
            Stream.Position = 0;
            byte[] bytes = new byte[(int)Stream.Length];
            int offset = 0;
            while (offset < bytes.Length)
            {
                int count = Stream.Read(bytes, offset, bytes.Length - offset);
                Guard.Check(count > 0);
                offset += count;
            }
            Guard.Check(Stream.ReadByte() == -1);
            Stream.Position = 0;
            return bytes;
        }

        internal string Sha256()
        {
            Stream.Position = 0;
            byte[] bytes;
            using (SHA256 hash = SHA256.Create()) bytes = hash.ComputeHash(Stream);
            Stream.Position = 0;
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        public void Dispose() { Stream.Dispose(); Handle.Dispose(); }
    }

    internal sealed class HeldPaths : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInfo
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfo info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder value, uint size, uint flags);
        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(SafeFileHandle handle);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(SafeFileHandle token, uint kind, IntPtr buffer, uint size, out uint required);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(SafeFileHandle handle, uint kind, uint requested,
            out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetSecurityDescriptorControl(IntPtr descriptor, out ushort control, out uint revision);
        [DllImport("advapi32.dll")]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool MakeSelfRelativeSD(IntPtr original, IntPtr relative, ref uint size);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr value);

        private readonly List<IDisposable> held = new List<IDisposable>();
        private readonly Dictionary<string, bool> directories = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private readonly string currentSid;
        internal readonly string Root;
        internal HeldFile Python;

        internal HeldPaths(string root)
        {
            Root = System.IO.Path.GetFullPath(root);
            Guard.Check(Root.Length >= 3 && Root.Length <= 160 && Guard.AsciiLetter(Root[0]) && Root[1] == ':' && Root[2] == '\\');
            foreach (char character in Root.Substring(2)) Guard.Check(character >= 32 && "<>:\"|?*".IndexOf(character) < 0);
            DriveInfo drive = new DriveInfo(System.IO.Path.GetPathRoot(Root));
            Guard.Check(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS");
            currentSid = CurrentSid();
            try
            {
                List<string> ancestors = new List<string>();
                for (DirectoryInfo part = new DirectoryInfo(Root); part != null; part = part.Parent) ancestors.Insert(0, part.FullName);
                foreach (string ancestor in ancestors) LockDirectory(ancestor, false);
                AssertWriteAccess(DirectoryHandle(Root));
            }
            catch { Dispose(); throw; }
        }

        private SafeFileHandle DirectoryHandle(string path)
        {
            // The root is opened again only as a borrowed reader while all ancestor
            // locks remain held. Register it before any ACL query can fail.
            SafeFileHandle handle = Open(path, true);
            held.Add(handle);
            return handle;
        }

        private void LockDirectory(string path, bool checkAcl)
        {
            if (directories.ContainsKey(path)) return;
            SafeFileHandle handle = Open(path, true);
            held.Add(handle);
            directories.Add(path, true);
            if (checkAcl) AssertWriteAccess(handle);
        }

        internal HeldFile LockFile(string relative)
        {
            string path = System.IO.Path.Combine(Root, relative.Replace('/', '\\'));
            DirectoryInfo parent = new DirectoryInfo(System.IO.Path.GetDirectoryName(path));
            List<string> parts = new List<string>();
            while (parent != null && parent.FullName.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase))
            {
                parts.Insert(0, parent.FullName);
                parent = parent.Parent;
            }
            foreach (string part in parts) LockDirectory(part, true);
            SafeFileHandle handle = Open(path, false);
            HeldFile file;
            try { file = new HeldFile(path, handle); }
            catch { handle.Dispose(); throw; }
            held.Add(file);
            AssertWriteAccess(handle);
            return file;
        }

        private static SafeFileHandle Open(string path, bool directory)
        {
            SafeFileHandle handle = CreateFileW(path, directory ? 0x20080u : 0x80020080u,
                directory ? 3u : 1u, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            try
            {
                FileInfo info = new FileInfo();
                Guard.Check(!handle.IsInvalid && GetFileType(handle) == 1 && GetFileInformationByHandle(handle, out info));
                Guard.Check((info.Attributes & 0x1400) == 0 && ((info.Attributes & 16) != 0) == directory && (directory || info.Links == 1));
                StringBuilder actual = new StringBuilder(512);
                uint count = GetFinalPathNameByHandleW(handle, actual, 512, 0);
                Guard.Check(count > 0 && count < 512 && String.Equals(actual.ToString().TrimEnd('\\'),
                    ("\\\\?\\" + path).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        internal void AssertClosedInventory(Dictionary<string, bool> expected)
        {
            foreach (string directory in directories.Keys)
            {
                if (!String.Equals(directory, Root, StringComparison.OrdinalIgnoreCase) &&
                    !directory.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase)) continue;
                int count = 0;
                foreach (string item in Directory.EnumerateFileSystemEntries(directory))
                {
                    Guard.Check(++count <= 200);
                    FileAttributes attributes = File.GetAttributes(item);
                    Guard.Check((attributes & FileAttributes.ReparsePoint) == 0);
                    if ((attributes & FileAttributes.Directory) != 0) Guard.Check(directories.ContainsKey(item));
                    else Guard.Check(expected.ContainsKey(item.Substring(Root.Length + 1).Replace('\\', '/')));
                }
            }
        }

        private static string CurrentSid()
        {
            SafeFileHandle token;
            Guard.Check(OpenProcessToken(GetCurrentProcess(), 8, out token));
            using (token)
            {
                uint size;
                GetTokenInformation(token, 1, IntPtr.Zero, 0, out size);
                Guard.Check(size >= 16 && size <= 4096);
                uint capacity = size;
                IntPtr buffer = Marshal.AllocHGlobal((int)size);
                try
                {
                    Guard.Check(GetTokenInformation(token, 1, buffer, capacity, out size) && size >= 16 && size <= capacity);
                    IntPtr sid = Marshal.ReadIntPtr(buffer);
                    long offset = sid.ToInt64() - buffer.ToInt64();
                    Guard.Check(offset >= 0 && offset <= size - 8);
                    int length = 8 + 4 * Marshal.ReadByte(sid, 1);
                    Guard.Check(offset + length <= size);
                    byte[] raw = new byte[length];
                    Marshal.Copy(sid, raw, 0, length);
                    return Sid(raw, 0, raw.Length);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        private void AssertWriteAccess(SafeFileHandle handle)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint error = GetSecurityInfo(handle, 1, 5, out owner, out group, out dacl, out sacl, out descriptor);
            try
            {
                Guard.Check(error == 0 && descriptor != IntPtr.Zero && owner != IntPtr.Zero && dacl != IntPtr.Zero);
                ushort control;
                uint revision;
                Guard.Check(GetSecurityDescriptorControl(descriptor, out control, out revision));
                uint size = GetSecurityDescriptorLength(descriptor);
                Guard.Check(size >= 20 && size <= 65536);
                IntPtr relative = IntPtr.Zero;
                try
                {
                    IntPtr source = descriptor;
                    if ((control & 0x8000) == 0)
                    {
                        size = 0;
                        MakeSelfRelativeSD(descriptor, IntPtr.Zero, ref size);
                        Guard.Check(size >= 20 && size <= 65536);
                        relative = Marshal.AllocHGlobal((int)size);
                        Guard.Check(MakeSelfRelativeSD(descriptor, relative, ref size));
                        source = relative;
                    }
                    byte[] raw = new byte[size];
                    Marshal.Copy(source, raw, 0, raw.Length);
                    ValidateSecurityDescriptor(raw, currentSid);
                }
                finally { if (relative != IntPtr.Zero) Marshal.FreeHGlobal(relative); }
            }
            finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
        }

        internal static string Sid(byte[] raw, int offset, int end)
        {
            Guard.Check(offset >= 0 && end <= raw.Length && offset + 8 <= end && raw[offset] == 1 && raw[offset + 1] <= 15);
            int length = 8 + raw[offset + 1] * 4;
            Guard.Check(offset + length <= end);
            ulong authority = 0;
            for (int index = 2; index < 8; index++) authority = authority * 256 + raw[offset + index];
            StringBuilder text = new StringBuilder("S-1-" + authority.ToString(CultureInfo.InvariantCulture));
            for (int index = 0; index < raw[offset + 1]; index++)
                text.Append('-').Append(BitConverter.ToUInt32(raw, offset + 8 + index * 4).ToString(CultureInfo.InvariantCulture));
            return text.ToString();
        }

        internal static void ValidateSecurityDescriptor(byte[] raw, string current)
        {
            Guard.Check(raw.Length >= 20 && raw.Length <= 65536 && raw[0] == 1 && (BitConverter.ToUInt16(raw, 2) & 0x8004) == 0x8004);
            int owner = checked((int)BitConverter.ToUInt32(raw, 4));
            Guard.Check(owner >= 20);
            string ownerSid = Sid(raw, owner, raw.Length);
            Guard.Check(Trusted(ownerSid, current));
            int offset = checked((int)BitConverter.ToUInt32(raw, 16));
            Guard.Check(offset >= 20 && offset + 8 <= raw.Length && (raw[offset] == 2 || raw[offset] == 4));
            int size = BitConverter.ToUInt16(raw, offset + 2);
            int count = BitConverter.ToUInt16(raw, offset + 4);
            Guard.Check(size >= 8 && offset + size <= raw.Length && count <= 2048);
            int end = offset + size;
            offset += 8;
            for (int index = 0; index < count; index++)
            {
                Guard.Check(offset + 8 <= end);
                int type = raw[offset];
                int length = BitConverter.ToUInt16(raw, offset + 2);
                Guard.Check((type == 0 || type == 1) && length >= 16 && offset + length <= end);
                string sid = Sid(raw, offset + 8, offset + length);
                Guard.Check(length == 16 + raw[offset + 9] * 4);
                uint access = BitConverter.ToUInt32(raw, offset + 4);
                if (type == 0 && (access & 0x500D0156u) != 0) Guard.Check(Trusted(sid, current));
                offset += length;
            }
            // AclSize may include free capacity after the counted ACEs. Windows
            // evaluates exactly AceCount entries; unused trailing bytes grant no rights.
            Guard.Check(offset <= end);
        }

        private static bool Trusted(string sid, string current)
        {
            return sid == current || sid == "S-1-5-18" || sid == "S-1-5-32-544";
        }

        public void Dispose()
        {
            for (int index = held.Count - 1; index >= 0; index--) held[index].Dispose();
            held.Clear();
        }
    }
}
