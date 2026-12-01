using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class StandaloneIdentity
{
    internal static object Capture()
    {
        using var identity = WindowsIdentity.GetCurrent();
        NativeToken.Check(OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0a, out var processToken));
        try
        {
            using var primary = new WindowsIdentity(processToken);
            var statistics = Read(processToken, 10);
            var logon = BitConverter.ToUInt64(statistics, 8);
            var impersonating = OpenThreadToken(GetCurrentThread(), 8, true, out var threadToken);
            var error = Marshal.GetLastWin32Error();
            if (impersonating) CloseHandle(threadToken);
            else if (error != 1008) throw new Win32Exception(error);
            using var process = Process.GetCurrentProcess();
            return new
            {
                pid = process.Id, processSessionId = process.SessionId, startAt = process.StartTime.ToUniversalTime(),
                primarySid = primary.User!.Value, effectiveSid = identity.User!.Value,
                system = primary.IsSystem, administrator = new WindowsPrincipal(primary).IsInRole(WindowsBuiltInRole.Administrator),
                primaryTokenType = BitConverter.ToInt32(Read(processToken, 8)), threadImpersonating = impersonating,
                restricted = IsTokenRestricted(processToken), elevationType = BitConverter.ToInt32(Read(processToken, 18)),
                elevated = BitConverter.ToInt32(Read(processToken, 20)) != 0, integritySid = Integrity(processToken),
                logonIdHex = logon.ToString("x16", CultureInfo.InvariantCulture), logonIdDecimal = logon.ToString(CultureInfo.InvariantCulture),
                environmentUser = Environment.UserName, profilePath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            };
        }
        finally { CloseHandle(processToken); }
    }

    private static string Integrity(IntPtr token)
    {
        GetTokenInformation(token, 25, IntPtr.Zero, 0, out var size);
        var buffer = Marshal.AllocHGlobal(size);
        try { NativeToken.Check(GetTokenInformation(token, 25, buffer, size, out _)); return new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value; }
        finally { Marshal.FreeHGlobal(buffer); }
    }
    private static byte[] Read(IntPtr token, int kind)
    {
        GetTokenInformation(token, kind, IntPtr.Zero, 0, out var size);
        var buffer = Marshal.AllocHGlobal(size);
        try { NativeToken.Check(GetTokenInformation(token, kind, buffer, size, out _)); var bytes = new byte[size]; Marshal.Copy(buffer, bytes, 0, size); return bytes; }
        finally { Marshal.FreeHGlobal(buffer); }
    }
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenThreadToken(IntPtr thread, uint access, bool asSelf, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool IsTokenRestricted(IntPtr token);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
