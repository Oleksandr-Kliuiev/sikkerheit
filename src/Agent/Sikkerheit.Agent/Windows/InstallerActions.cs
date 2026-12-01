using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Sikkerheit.Agent.Windows;

/// <summary>Fixed, deferred MSI actions. No paths, commands or credentials are accepted from MSI properties.</summary>
[SupportedOSPlatform("windows")]
internal static class InstallerActions
{
    public static int Run(string verb)
    {
        if (!WindowsIdentity.GetCurrent().IsSystem) return 5;
        try
        {
            if (verb == "--installer-configure-recovery") ConfigureRecovery();
            else if (verb == "--installer-remove-data") RemoveData();
            else return 87;
            return 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or Win32Exception)
        {
            Console.Error.WriteLine($"Installer action failed: {exception.GetType().Name}");
            return 1603;
        }
    }

    private static void RemoveData()
    {
        var parent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sikkerheit");
        // Never traverse a substituted parent or junction. Child links are deleted without following them.
        if (Directory.Exists(parent) && (File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Unexpected data parent link");
        var path = Path.Combine(parent, "Agent");
        if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        Sikkerheit.Agent.Status.WindowsStatusFile.Remove();
    }

    private static void ConfigureRecovery()
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new Win32Exception();
        try
        {
            var service = OpenService(manager, "Sikkerheit.Agent", 18);
            if (service == IntPtr.Zero) throw new Win32Exception();
            try
            {
                var actions = Marshal.AllocHGlobal(24);
                try
                {
                    for (var i = 0; i < 3; i++)
                    {
                        Marshal.WriteInt32(actions, i * 8, 1); // SC_ACTION_RESTART
                        Marshal.WriteInt32(actions, i * 8 + 4, 60000);
                    }
                    var configuration = new FailureActions { ResetPeriod = 86400, Count = 3, Actions = actions };
                    if (!ChangeServiceConfig2(service, 2, ref configuration)) throw new Win32Exception();
                    var flag = 1;
                    if (!SetFailureFlag(service, 4, ref flag)) throw new Win32Exception();
                }
                finally { Marshal.FreeHGlobal(actions); }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FailureActions
    {
        public uint ResetPeriod;
        public IntPtr RebootMessage;
        public IntPtr Command;
        public uint Count;
        public IntPtr Actions;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2(IntPtr service, uint level, ref FailureActions configuration);
    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFailureFlag(IntPtr service, uint level, ref int flag);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
