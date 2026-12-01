using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal static class LocalPolicyFacts
{
    public static JsonObject LoginPolicy()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
        var inactivityPresent = key?.GetValueNames().Contains("InactivityTimeoutSecs", StringComparer.OrdinalIgnoreCase) == true;
        var inactivity = MachineInactivityPolicy.Read(key is not null, inactivityPresent,
            inactivityPresent ? key!.GetValue("InactivityTimeoutSecs") : null);
        bool? uac = key?.GetValue("EnableLUA") switch { 0 => false, 1 => true, _ => null };
        var length = Modals(0, 0);
        var threshold = Modals(3, 8);
        return new JsonObject { ["inactivitySeconds"] = inactivity, ["uacEnabled"] = uac,
            ["minimumPasswordLength"] = length, ["lockoutThreshold"] = threshold,
            ["scope"] = "machine_and_local_accounts" };
    }

    private static int Modals(uint level, int offset)
    {
        var status = NetUserModalsGet(null, level, out var buffer);
        try
        {
            if (status != 0) Throw(status);
            if (buffer == IntPtr.Zero) throw new CollectorException(ReasonCodes.Unsupported, "Missing local account policy");
            return Marshal.ReadInt32(buffer, offset);
        }
        finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
    }

    public static JsonObject AuditPolicy()
    {
        if (!AuditEnumerateSubCategories(IntPtr.Zero, true, out var ids, out var count)) Throw((uint)Marshal.GetLastWin32Error());
        IntPtr policies = IntPtr.Zero;
        try
        {
            if (count is 0 or > 100) throw new CollectorException(ReasonCodes.Unsupported, "Unexpected audit categories");
            if (!AuditQuerySystemPolicy(ids, count, out policies)) Throw((uint)Marshal.GetLastWin32Error());
            var rows = new JsonArray();
            for (var i = 0; i < count; i++)
            {
                var policy = Marshal.PtrToStructure<AuditPolicyInfo>(policies + i * Marshal.SizeOf<AuditPolicyInfo>());
                rows.Add(new JsonObject { ["id"] = policy.Subcategory.ToString("D"),
                    ["success"] = (policy.Flags & 1) != 0, ["failure"] = (policy.Flags & 2) != 0 });
            }
            return new JsonObject { ["subcategories"] = rows, ["complete"] = true };
        }
        finally
        {
            if (ids != IntPtr.Zero) AuditFree(ids);
            if (policies != IntPtr.Zero) AuditFree(policies);
        }
    }

    private static void Throw(uint error) => throw new CollectorException(error == 5 ? ReasonCodes.PermissionDenied
        : ReasonCodes.TemporaryError, new Win32Exception((int)error).Message);

    [StructLayout(LayoutKind.Sequential)]
    private struct AuditPolicyInfo { public Guid Subcategory; public uint Flags; public Guid Category; }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetUserModalsGet(string? server, uint level, out IntPtr buffer);
    [DllImport("netapi32.dll")]
    private static extern uint NetApiBufferFree(IntPtr buffer);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditEnumerateSubCategories(IntPtr category, [MarshalAs(UnmanagedType.U1)] bool all,
        out IntPtr buffer, out uint count);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy(IntPtr ids, uint count, out IntPtr buffer);
    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);
}
