using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class LabProfile
{
    internal static int Remove(string root)
    {
        var account = LabAccount.Owned(root); var sid = account["sid"]!.GetValue<string>(); var name = account["name"]!.GetValue<string>();
        var taskName = StandardUserTask.Name(root);
        using (var tasks = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
        using (var processes = tasks.Get())
            foreach (ManagementObject process in processes)
                try
                {
                    using var owner = process.InvokeMethod("GetOwnerSid", null, null);
                    if (owner is not null && Convert.ToUInt32(owner["ReturnValue"]) == 0 && (string?)owner["Sid"] == sid)
                        throw new InvalidDataException("An owned user process is still alive");
                }
                catch (ManagementException) { } // Processes can exit during enumeration.
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!; scheduler.Connect();
        dynamic folder = scheduler.GetFolder(@"\");
        try
        {
            try { var task = folder.GetTask(taskName); Marshal.FinalReleaseComObject(task); throw new InvalidDataException("Remove the owned task before deleting its profile"); }
            catch (Exception e) when (e.HResult == unchecked((int)0x80070002)) { }
        }
        finally { Marshal.FinalReleaseComObject(folder); Marshal.FinalReleaseComObject(scheduler); }
        using var query = new ManagementObjectSearcher("SELECT * FROM Win32_UserProfile WHERE SID='" + sid + "'");
        using var profiles = query.Get();
        var unloads = new Dictionary<string, int>();
        foreach (ManagementObject profile in profiles)
        {
            var path = (string)profile["LocalPath"]; var expected = @"C:\Users\" + name;
            if ((bool)profile["Special"] || (path != expected && !path.StartsWith(expected + ".", StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Foreign profile path refused");
            // Use the supported profile deletion API first. No global service or session is stopped.
            if (!DeleteProfile(sid, path, null))
            {
                var firstError = Marshal.GetLastWin32Error();
                NativeToken.EnablePrivilege("SeBackupPrivilege"); NativeToken.EnablePrivilege("SeRestorePrivilege");
                foreach (var hive in new[] { sid + "_Classes", sid })
                {
                    var status = RegUnLoadKey(new IntPtr(unchecked((int)0x80000003)), hive);
                    unloads[hive.EndsWith("_Classes", StringComparison.Ordinal) ? "classes" : "user"] = status;
                    if (status is not (0 or 2))
                    {
                        // Only the newly created, proven idle lab SID can reach this branch.
                        // Windows can retain profile hive handles after the batch task has ended.
                        var forced = UnloadIdleHive(hive);
                        unloads[hive.EndsWith("_Classes", StringComparison.Ordinal) ? "classesForced" : "userForced"] = forced;
                        Program.Save(root, "profile-unload-attempt", new { sid, firstError, unloads });
                        if (forced != 0) throw new Win32Exception(forced, "Owned idle profile hive unload failed: " + forced);
                    }
                }
                var deleted = false;
                for (var retry = 0; retry < 10 && !deleted; retry++) { deleted = DeleteProfile(sid, path, null); if (!deleted) Thread.Sleep(200); }
                if (!deleted) throw new Win32Exception();
            }
            if (Directory.Exists(path)) throw new InvalidDataException("Owned profile directory remains");
        }
        Program.Save(root, "profile-removed", new { passed = true, sid, unloads, existingProfilesTouched = false });
        return 0;
    }
    private static int UnloadIdleHive(string sid)
    {
        var text = @"\Registry\User\" + sid;
        var value = new UnicodeString { Buffer = Marshal.StringToHGlobalUni(text), Length = checked((ushort)(text.Length * 2)), MaximumLength = checked((ushort)((text.Length + 1) * 2)) };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
        try
        {
            Marshal.StructureToPtr(value, pointer, false);
            var attributes = new ObjectAttributes { Length = Marshal.SizeOf<ObjectAttributes>(), Name = pointer, Attributes = 0x40 };
            var status = NtUnloadKey2(ref attributes, 1); // REG_FORCE_UNLOAD, owned idle test hive only.
            return status is 0 or 0xc0000034 or 0xc000003a ? 0 : checked((int)RtlNtStatusToDosError(status));
        }
        finally { Marshal.FreeHGlobal(pointer); Marshal.FreeHGlobal(value.Buffer); }
    }
    [StructLayout(LayoutKind.Sequential)] private struct UnicodeString { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] private struct ObjectAttributes { public int Length; public IntPtr Root, Name; public uint Attributes; public IntPtr Descriptor, Quality; }
    [DllImport("ntdll.dll")] private static extern uint NtUnloadKey2(ref ObjectAttributes attributes, uint flags);
    [DllImport("ntdll.dll")] private static extern uint RtlNtStatusToDosError(uint status);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool DeleteProfile(string sid, string path, string? computer);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] private static extern int RegUnLoadKey(IntPtr key, string subkey);
}
