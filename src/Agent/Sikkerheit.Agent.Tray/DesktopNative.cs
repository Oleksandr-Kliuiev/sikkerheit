using System.Runtime.InteropServices;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal static class DesktopNative
{
    internal static readonly uint ShowMessage = RegisterWindowMessage("Sikkerheit.Tray.Show.v1");
    internal static void ShowExistingCard() => PostMessage(new IntPtr(0xffff), ShowMessage, IntPtr.Zero, IntPtr.Zero);
    internal static void RegisterRestart() => RegisterApplicationRestart("--background", 0);

    internal static (ServicePresence State, uint Pid) ReadService()
    {
        var manager = OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT only
        if (manager == IntPtr.Zero) return (ServicePresence.Unknown, 0);
        try
        {
            var service = OpenService(manager, "Sikkerheit.Agent", 4); // SERVICE_QUERY_STATUS only
            if (service == IntPtr.Zero) return (Marshal.GetLastWin32Error() == 1060 ? ServicePresence.Missing : ServicePresence.Unknown, 0);
            try
            {
                if (!QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatus>(), out _)) return (ServicePresence.Unknown, 0);
                return (status.State switch { 1 => ServicePresence.Stopped, 4 => ServicePresence.Running, _ => ServicePresence.Transitioning }, status.Pid);
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type, State, Controls, Win32Exit, ServiceExit, Checkpoint, WaitHint, Pid, Flags;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, int size, out int needed);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessage(string name);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegisterApplicationRestart(string commandLine, int flags);
}
