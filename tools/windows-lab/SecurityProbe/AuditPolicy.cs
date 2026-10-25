using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class AuditPolicy
{
    private static readonly Guid ProcessCreation = new("0cce922b-69ae-11d9-bed3-505054503030");
    internal sealed record Setting(string Path, string Name, bool HadValue, int Value, string[] CreatedKeys);
    internal sealed record Baseline(uint ProcessFlags, Setting[] Settings, bool AgentSourceExisted, string OwnSource);

    internal static int Apply(string root)
    {
        if (File.Exists(Path.Combine(root, "audit-before.json"))) throw new InvalidDataException("Existing audit change refused");
        NativeToken.EnablePrivilege("SeSecurityPrivilege");
        var source = "Sikkerheit.NativeComLab." + Program.Profile(root)["identifier"]!.GetValue<string>();
        if (EventLog.SourceExists(source)) throw new InvalidDataException("Existing own source refused");
        var settings = new[]
        {
            Snapshot(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
            Snapshot(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled"),
        };
        var before = new Baseline(Flags(), settings, EventLog.SourceExists("Sikkerheit.Agent"), source);
        Program.Save(root, "audit-before", before); // Write the exact rollback before any change.
        SetFlags((before.ProcessFlags & 3) | 1);
        foreach (var value in settings)
        {
            using var key = Registry.LocalMachine.CreateSubKey(value.Path);
            key.SetValue(value.Name, 1, RegistryValueKind.DWord);
        }
        EventLog.CreateEventSource(new EventSourceCreationData(source, "Application"));
        EventLog.WriteEntry(source, "SK_NATIVE_LOG_MARKER_" + Program.Profile(root)["identifier"]!.GetValue<string>(), EventLogEntryType.Warning, 9001);
        Program.Save(root, "audit-enabled", new { passed = true, processCreationSuccess = (Flags() & 1) != 0, source });
        return 0;
    }

    internal static int Restore(string root)
    {
        var file = Path.Combine(root, "audit-before.json");
        if (!File.Exists(file)) return 0;
        var before = JsonSerializer.Deserialize<Baseline>(File.ReadAllText(file))!;
        NativeToken.EnablePrivilege("SeSecurityPrivilege");
        var current = Flags();
        if (current != before.ProcessFlags && current != ((before.ProcessFlags & 3) | 1)) throw new InvalidDataException("Audit policy drift; refusing unrelated overwrite");
        SetFlags(before.ProcessFlags == 0 ? 4u : before.ProcessFlags);
        foreach (var value in before.Settings)
        {
            using (var key = Registry.LocalMachine.OpenSubKey(value.Path, writable: true))
            {
                var actual = key?.GetValue(value.Name);
                if (actual is not null && Convert.ToInt32(actual, System.Globalization.CultureInfo.InvariantCulture) != 1
                    && (!value.HadValue || Convert.ToInt32(actual, System.Globalization.CultureInfo.InvariantCulture) != value.Value))
                    throw new InvalidDataException("Registry audit setting drift");
                if (value.HadValue) key!.SetValue(value.Name, value.Value, RegistryValueKind.DWord);
                else key?.DeleteValue(value.Name, throwOnMissingValue: false);
            }
            foreach (var path in value.CreatedKeys.Reverse())
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key is not null && key.SubKeyCount == 0 && key.ValueCount == 0) Registry.LocalMachine.DeleteSubKey(path);
            }
        }
        if (EventLog.SourceExists(before.OwnSource)) EventLog.DeleteEventSource(before.OwnSource);
        if (!before.AgentSourceExisted && EventLog.SourceExists("Sikkerheit.Agent"))
        {
            using var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent");
            if (service is not null) throw new InvalidDataException("Do not remove the source of an existing agent");
            EventLog.DeleteEventSource("Sikkerheit.Agent");
        }
        if ((Flags() & 3) != (before.ProcessFlags & 3)) throw new InvalidDataException("Audit restoration mismatch");
        Program.Save(root, "audit-restored", new { passed = true, processFlagsRestored = true, registryRestored = true, ownSourceRemoved = true, historicalEventsRetained = true });
        return 0;
    }

    internal static bool Verify(string root)
    {
        if (!File.Exists(Path.Combine(root, "audit-before.json")))
            return !File.Exists(Path.Combine(root, "audit-enabled.json"))
                && !EventLog.SourceExists("Sikkerheit.NativeComLab." + Program.Profile(root)["identifier"]!.GetValue<string>());
        var before = JsonSerializer.Deserialize<Baseline>(File.ReadAllText(Path.Combine(root, "audit-before.json")))!;
        NativeToken.EnablePrivilege("SeSecurityPrivilege");
        if ((Flags() & 3) != (before.ProcessFlags & 3) || EventLog.SourceExists(before.OwnSource)
            || EventLog.SourceExists("Sikkerheit.Agent") != before.AgentSourceExisted) return false;
        foreach (var value in before.Settings)
        {
            using var key = Registry.LocalMachine.OpenSubKey(value.Path);
            var actual = key?.GetValue(value.Name);
            if ((actual is not null) != value.HadValue) return false;
            if (actual is not null && (key!.GetValueKind(value.Name) != RegistryValueKind.DWord
                || Convert.ToInt32(actual, System.Globalization.CultureInfo.InvariantCulture) != value.Value)) return false;
        }
        return true;
    }

    private static Setting Snapshot(string path, string name)
    {
        var missing = new List<string>(); var current = "";
        foreach (var segment in path.Split('\\'))
        {
            current = current.Length == 0 ? segment : current + "\\" + segment;
            using var part = Registry.LocalMachine.OpenSubKey(current);
            if (part is null) missing.Add(current);
        }
        using var key = Registry.LocalMachine.OpenSubKey(path);
        var value = key?.GetValue(name);
        if (value is not null && key!.GetValueKind(name) != RegistryValueKind.DWord) throw new InvalidDataException("Unexpected audit value type");
        return new Setting(path, name, value is not null, value is null ? 0 : Convert.ToInt32(value, System.Globalization.CultureInfo.InvariantCulture), [.. missing]);
    }

    private static uint Flags()
    {
        var guid = ProcessCreation;
        if (!AuditQuerySystemPolicy(ref guid, 1, out var pointer)) throw new Win32Exception();
        try { return Marshal.PtrToStructure<PolicyInformation>(pointer).Flags; }
        finally { AuditFree(pointer); }
    }
    private static void SetFlags(uint flags)
    {
        var value = new PolicyInformation { SubCategory = ProcessCreation, Flags = flags };
        if (!AuditSetSystemPolicy(ref value, 1)) throw new Win32Exception();
    }
    [StructLayout(LayoutKind.Sequential)] private struct PolicyInformation { public Guid SubCategory; public uint Flags; public Guid Category; }
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr information);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.U1)] private static extern bool AuditSetSystemPolicy(ref PolicyInformation information, uint count);
    [DllImport("advapi32.dll")] private static extern void AuditFree(IntPtr buffer);
}
