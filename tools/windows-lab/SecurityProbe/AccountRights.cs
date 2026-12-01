using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class AccountRights
{
    internal static string[] BatchAccounts()
    {
        using var policy = new Policy();
        var right = Unicode("SeBatchLogonRight");
        try
        {
            var status = LsaEnumerateAccountsWithUserRight(policy.Handle, ref right, out var buffer, out var count);
            if (status == 0x8000001a) return [];
            Check(status);
            try { return Enumerable.Range(0, checked((int)count)).Select(i => new SecurityIdentifier(Marshal.ReadIntPtr(buffer, i * IntPtr.Size)).Value).Order(StringComparer.Ordinal).ToArray(); }
            finally { LsaFreeMemory(buffer); }
        }
        finally { Marshal.FreeHGlobal(right.Buffer); }
    }

    internal static void AddBatch(string sid)
    {
        using var policy = new Policy(); var pointer = Sid(sid); var right = Unicode("SeBatchLogonRight");
        try { Check(LsaAddAccountRights(policy.Handle, pointer, [right], 1)); }
        finally { Marshal.FreeHGlobal(pointer); Marshal.FreeHGlobal(right.Buffer); }
    }

    internal static void RemoveOwned(string sid)
    {
        using var policy = new Policy(); var pointer = Sid(sid);
        try
        {
            var status = LsaRemoveAccountRights(policy.Handle, pointer, true, IntPtr.Zero, 0);
            if (status != 0xc0000034) Check(status);
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }

    private static IntPtr Sid(string sid)
    {
        var value = new SecurityIdentifier(sid); var bytes = new byte[value.BinaryLength]; value.GetBinaryForm(bytes, 0);
        var pointer = Marshal.AllocHGlobal(bytes.Length); Marshal.Copy(bytes, 0, pointer, bytes.Length); return pointer;
    }
    private static LsaString Unicode(string text) => new() { Buffer = Marshal.StringToHGlobalUni(text), Length = checked((ushort)(text.Length * 2)), MaximumLength = checked((ushort)((text.Length + 1) * 2)) };
    private static void Check(uint status) { if (status != 0) throw new Win32Exception(checked((int)LsaNtStatusToWinError(status))); }
    private sealed class Policy : IDisposable
    {
        internal IntPtr Handle;
        internal Policy() { var attributes = new ObjectAttributes { Length = Marshal.SizeOf<ObjectAttributes>() }; Check(LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x811, out Handle)); }
        public void Dispose() { if (Handle != IntPtr.Zero) { LsaClose(Handle); Handle = IntPtr.Zero; } }
    }
    [StructLayout(LayoutKind.Sequential)] private struct LsaString { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] private struct ObjectAttributes { public int Length; public IntPtr Root, Name; public uint Attributes; public IntPtr Descriptor, Quality; }
    [DllImport("advapi32.dll")] private static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")] private static extern uint LsaEnumerateAccountsWithUserRight(IntPtr policy, ref LsaString right, out IntPtr buffer, out uint count);
    [DllImport("advapi32.dll")] private static extern uint LsaAddAccountRights(IntPtr policy, IntPtr sid, LsaString[] rights, uint count);
    [DllImport("advapi32.dll")] private static extern uint LsaRemoveAccountRights(IntPtr policy, IntPtr sid, [MarshalAs(UnmanagedType.U1)] bool all, IntPtr rights, uint count);
    [DllImport("advapi32.dll")] private static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("advapi32.dll")] private static extern uint LsaFreeMemory(IntPtr memory);
    [DllImport("advapi32.dll")] private static extern uint LsaClose(IntPtr policy);
}
