using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class NativeToken
{
    internal static int Run(string root, int sourcePid, bool controlOnly = false)
    {
        using var sourceProcess = Process.GetProcessById(sourcePid);
        var process = OpenProcess(0x1000, false, sourcePid);
        if (process == IntPtr.Zero) throw new Win32Exception();
        IntPtr token = IntPtr.Zero, restricted = IntPtr.Zero;
        try
        {
            Check(OpenProcessToken(process, 0x8b, out token));
            using (var source = new WindowsIdentity(token))
                if (source.IsSystem || source.User?.Value != Program.Profile(root)["operatorSid"]!.GetValue<string>())
                    throw new InvalidDataException("The existing approved SSH user token is required");
            var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var bytes = new byte[admin.BinaryLength]; admin.GetBinaryForm(bytes, 0);
            var sid = Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes, 0, sid, bytes.Length);
                Check(CreateRestrictedToken(token, 1, 1, [new SidAndAttributes { Sid = sid }], 0, IntPtr.Zero, 0, IntPtr.Zero, out restricted));
            }
            finally { Marshal.FreeHGlobal(sid); }
            var medium = new SecurityIdentifier("S-1-16-8192");
            var label = Marshal.AllocHGlobal(Marshal.SizeOf<SidAndAttributes>() + medium.BinaryLength);
            try
            {
                bytes = new byte[medium.BinaryLength]; medium.GetBinaryForm(bytes, 0);
                var pointer = label + Marshal.SizeOf<SidAndAttributes>(); Marshal.Copy(bytes, 0, pointer, bytes.Length);
                Marshal.StructureToPtr(new SidAndAttributes { Sid = pointer, Attributes = 0x20 }, label, false);
                Check(SetTokenInformation(restricted, 25, label, Marshal.SizeOf<SidAndAttributes>() + bytes.Length));
            }
            finally { Marshal.FreeHGlobal(label); }
            var config = Path.Combine(root, "probe", controlOnly ? "token-config.json" : "user-config.json");
            using var output = new FileStream(Path.Combine(root, controlOnly ? "token-control.private.json" : "user-result.private.json"), FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            using var writer = new StreamWriter(output, new UTF8Encoding(false)) { AutoFlush = true };
            var console = Console.Out;
            using var impersonation = new Microsoft.Win32.SafeHandles.SafeAccessTokenHandle(restricted);
            restricted = IntPtr.Zero; // The safe handle owns the restricted token from here.
            int exit;
            try
            {
                Console.SetOut(writer);
                exit = WindowsIdentity.RunImpersonated(impersonation, () => UserAccess.Run(config));
            }
            finally { Console.SetOut(console); }
            Program.Save(root, controlOnly ? "token-launch" : "restricted-launch", new { sourcePid, pid = Environment.ProcessId, exitCode = exit,
                disabledMaximumPrivileges = true, administratorsDenyOnly = true, integrity = "medium", passwordUsed = false,
                context = "thread_impersonation", hostProcessSystem = WindowsIdentity.GetCurrent().IsSystem });
            return exit;
        }
        finally { if (restricted != IntPtr.Zero) CloseHandle(restricted); if (token != IntPtr.Zero) CloseHandle(token); CloseHandle(process); }
    }

    internal static void EnablePrivilege(string name)
    {
        Check(OpenProcessToken(Process.GetCurrentProcess().Handle, 0x28, out var token));
        try
        {
            Check(LookupPrivilegeValue(null, name, out var luid));
            var value = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            Check(AdjustTokenPrivileges(token, false, ref value, 0, IntPtr.Zero, IntPtr.Zero));
            if (Marshal.GetLastWin32Error() != 0) throw new Win32Exception();
        }
        finally { CloseHandle(token); }
    }

    internal static int WaitExit(string root, int pid, string receipt = "fault-process-exit")
    {
        using var process = Process.GetProcessById(pid);
        if (!string.Equals(process.MainModule!.FileName, Path.Combine(root, "probe", "Sikkerheit.WindowsSecurityProbe.exe"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Only the owned fault fixture may be monitored");
        // Keep the actual process handle until exit retrieval. Reopening a finished external PID loses ExitCode.
        var handle = OpenProcess(0x101000, false, pid);
        if (handle == IntPtr.Zero) throw new Win32Exception();
        try
        {
            if (WaitForSingleObject(handle, 180000) != 0) throw new TimeoutException("The fault service did not exit");
            Check(GetExitCodeProcess(handle, out var code));
            Program.Save(root, receipt, new { pid, exitCode = code, at = DateTimeOffset.UtcNow });
            return code == 1 ? 0 : 1;
        }
        finally { CloseHandle(handle); }
    }

    internal static int ExitControl(string root)
    {
        var start = new ProcessStartInfo(Path.Combine(root, "probe", "Sikkerheit.WindowsSecurityProbe.exe")) { UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("exit-one-control"); start.ArgumentList.Add(root);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Own control process not started");
        return WaitExit(root, child.Id, "exit-code-control");
    }

    internal static void Check(bool result) { if (!result) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    [StructLayout(LayoutKind.Sequential)] private struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] private struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr handle, out uint exitCode);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool CreateRestrictedToken(IntPtr token, uint flags, uint count, [In] SidAndAttributes[] disable,
        uint deleteCount, IntPtr delete, uint restrictCount, IntPtr restrict, out IntPtr result);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool SetTokenInformation(IntPtr token, int kind, IntPtr info, int bytes);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges privileges, uint length, IntPtr previous, IntPtr returned);
}
