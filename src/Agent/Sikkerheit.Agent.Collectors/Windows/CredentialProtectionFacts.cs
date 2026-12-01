using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Sikkerheit.Agent.Collectors.Windows;

/// <summary>Read-only registry and limited process metadata. No process memory access or privilege adjustment.</summary>
[SupportedOSPlatform("windows")]
internal static class CredentialProtectionFacts
{
    private const uint QueryLimitedInformation = 0x1000;
    private const int ProcessProtectionLevelInfo = 7;

    internal static JsonObject Read()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new CollectorException(ReasonCodes.Unsupported, "Credential protection is qualified for native x64 only");
        return CredentialProtectionEvidence.Create(
            Setting(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"),
            Setting(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"),
            ProtectionLevel(), Environment.OSVersion.Version.Build);
    }

    private static RegistryProtectionSetting Setting(string path, string name)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = root.OpenSubKey(path);
            if (key is null || !key.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase)) return new(true, false, null);
            var raw = key.GetValue(name);
            return new(true, true, key.GetValueKind(name) == RegistryValueKind.DWord && raw is int value && value >= 0 ? value : null);
        }
        catch (Exception error) when (error is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { return new(false, false, null); }
    }

    private static uint? ProtectionLevel()
    {
        Process[] processes = [];
        try
        {
            processes = Process.GetProcessesByName("lsass");
            if (processes.Length != 1) return null;
            return ProcessProtectionLevel(processes[0].Id);
        }
        catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception
            or UnauthorizedAccessException or EntryPointNotFoundException)
        { return null; }
        finally { foreach (var process in processes) process.Dispose(); }
    }

    internal static uint? ProcessProtectionLevel(int processId)
    {
        if (processId <= 0) return null;
        using var handle = OpenProcess(QueryLimitedInformation, false, processId);
        if (handle.IsInvalid) return null;
        var path = new StringBuilder(32768); var length = (uint)path.Capacity;
        if (!QueryFullProcessImageName(handle, 0, path, ref length)
            || !string.Equals(path.ToString(), Path.Combine(Environment.SystemDirectory, "lsass.exe"), StringComparison.OrdinalIgnoreCase))
            return null;
        return GetProcessInformation(handle, ProcessProtectionLevelInfo, out var level, sizeof(uint)) ? level : null;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder path, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessInformation(SafeProcessHandle process, int informationClass, out uint information, uint size);
}
