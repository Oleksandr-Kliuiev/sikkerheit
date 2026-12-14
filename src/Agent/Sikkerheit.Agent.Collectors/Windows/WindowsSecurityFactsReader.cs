using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal sealed class WindowsSecurityFactsReader : IWindowsSecurityFactsReader
{
    public JsonObject Read(string checkId) => checkId switch
    {
        "WIN-015" => SoftwareInventory.Read(),
        "WIN-016" => new JsonObject { ["inventoryCheckId"] = "WIN-015" },
        "WIN-017" => DefenderHardening(),
        "WIN-018" => LocalPolicyFacts.LoginPolicy(),
        "WIN-019" => LocalPolicyFacts.AuditPolicy(),
        "WIN-020" => Accounts(),
        "WIN-021" => LapsFacts.Read(),
        "WIN-022" => DeviceGuard(),
        "WIN-023" => LegacyServices(),
        "WIN-024" => FirewallManagementFacts.Read(),
        "WIN-025" => CredentialProtectionFacts.Read(),
        "WIN-026" => WindowsHealth.Disk(),
        "WIN-027" => WindowsHealth.Battery(),
        "WIN-028" => WindowsHealth.Defender(),
        "WIN-031" => WindowsHealth.Services(),
        "WIN-032" => WindowsHealth.Certificates(),
        "WIN-036" => WindowsHealth.Hardware(),
        _ => throw new CollectorException(ReasonCodes.Unsupported, "Unknown security check"),
    };

    private static object? Value(ManagementBaseObject row, string name) =>
        row.Properties.Cast<PropertyData>().FirstOrDefault(p => p.Name == name)?.Value;

    private static bool? Flag(ManagementBaseObject row, string name) => Value(row, name) as bool?;
    private static long? Numeric(ManagementBaseObject row, string name) => Value(row, name) is { } value
        ? Convert.ToInt64(value, CultureInfo.InvariantCulture) : null;

    private static JsonObject DefenderHardening()
    {
        const string scope = @"root\Microsoft\Windows\Defender";
        var status = Wmi.Select(scope, "SELECT IsTamperProtected FROM MSFT_MpComputerStatus",
            r => Flag(r, "IsTamperProtected"), requireProvider: true);
        var preferences = Wmi.Select(scope, "SELECT * FROM MSFT_MpPreference", r =>
        {
            var ids = Value(r, "AttackSurfaceReductionRules_Ids") as string[];
            var actions = Value(r, "AttackSurfaceReductionRules_Actions") as Array;
            var rules = new JsonArray();
            if (ids is { Length: > 100 }) throw new CollectorException(ReasonCodes.Unsupported, "Too many ASR rules");
            foreach (var (id, index) in (ids ?? []).Select((id, index) => (id, index)))
            {
                if (!Guid.TryParse(id, out var guid)) throw new CollectorException(ReasonCodes.Unsupported, "Invalid ASR id");
                var action = actions is not null && index < actions.Length
                    ? Convert.ToInt32(actions.GetValue(index), CultureInfo.InvariantCulture) : -1;
                rules.Add(new JsonObject { ["id"] = guid.ToString("D"), ["action"] = action switch
                    { 0 => "disabled", 1 => "block", 2 => "audit", 6 => "warn", _ => "unknown" } });
            }
            var exclusionLists = new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension", "ExclusionIpAddress" }
                .Select(name => Value(r, name)).ToArray();
            var exclusionsKnown = new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension", "ExclusionIpAddress" }
                .All(name => r.Properties.Cast<PropertyData>().Any(property => property.Name == name))
                && exclusionLists.All(value => value is Array);
            return new JsonObject
            {
                ["tamperProtected"] = status.Count == 1 ? status[0] : null,
                ["cloudProtection"] = Numeric(r, "MAPSReporting") switch { 0 => false, 1 or 2 => true, _ => null },
                ["blockAtFirstSeen"] = Flag(r, "DisableBlockAtFirstSeen") is { } disabled ? !disabled : null,
                ["puaProtection"] = Numeric(r, "PUAProtection") switch { 0 or 2 => false, 1 => true, _ => null },
                // Hidden or null lists do not prove zero exclusions. Only counts leave the reader.
                ["exclusionCount"] = exclusionsKnown ? exclusionLists.Sum(v => (v as Array)?.Length ?? 0) : null,
                ["asrRules"] = rules,
            };
        }, requireProvider: true);
        return preferences.Count == 1 ? preferences[0]
            : throw new CollectorException(ReasonCodes.Unsupported, "Defender preferences unavailable");
    }

    private static JsonObject Accounts()
    {
        var rows = Wmi.Select(@"root\CIMV2",
            "SELECT SID, Disabled, PasswordRequired, PasswordExpires FROM Win32_UserAccount WHERE LocalAccount = TRUE",
            r => new JsonObject { ["sid"] = Value(r, "SID") as string,
                ["disabled"] = Flag(r, "Disabled"), ["passwordRequired"] = Flag(r, "PasswordRequired"),
                ["passwordExpires"] = Flag(r, "PasswordExpires") }, requireProvider: true);
        return new JsonObject { ["accounts"] = new JsonArray(rows.Take(200).Cast<JsonNode?>().ToArray()),
            ["complete"] = rows.Count <= 200 };
    }

    private static JsonObject DeviceGuard()
    {
        var rows = Wmi.Select(@"root\Microsoft\Windows\DeviceGuard", "SELECT * FROM Win32_DeviceGuard", r =>
        {
            var services = Value(r, "SecurityServicesRunning") as Array;
            bool? Running(uint id) => services is null ? null : services.Cast<object>()
                .Any(v => Convert.ToUInt32(v, CultureInfo.InvariantCulture) == id);
            return new JsonObject
            {
                ["vbsRunning"] = Numeric(r, "VirtualizationBasedSecurityStatus") switch
                    { 0 or 1 => false, 2 => true, _ => null },
                ["credentialGuardRunning"] = Running(1), ["hvciRunning"] = Running(2),
            };
        }, requireProvider: true);
        return rows.Count == 1 ? rows[0] : throw new CollectorException(ReasonCodes.Unsupported, "DeviceGuard unavailable");
    }

    private static JsonObject LegacyServices()
    {
        var rows = Wmi.Select(@"root\CIMV2",
            "SELECT Name, State, StartMode FROM Win32_Service WHERE Name='RemoteRegistry' OR Name='TlntSvr' OR Name='SNMP'",
            r => (Name: Value(r, "Name") as string, State: Value(r, "State") as string, Mode: Value(r, "StartMode") as string),
            requireProvider: true);
        var services = new JsonArray();
        foreach (var name in new[] { "RemoteRegistry", "TlntSvr", "SNMP" })
        {
            var row = rows.SingleOrDefault(r => r.Name == name);
            services.Add(new JsonObject { ["name"] = name, ["installed"] = row.Name is not null,
                ["running"] = row.Name is null ? null : row.State switch { "Running" => true, "Stopped" => false, _ => (bool?)null },
                ["startMode"] = row.Name is null ? "absent" : row.Mode switch
                    { "Auto" => "auto", "Manual" => "manual", "Disabled" => "disabled", _ => "unknown" } });
        }
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var driver = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\mrxsmb10");
        bool? enabled = driver is null ? false : driver.GetValue("Start") switch
            { 4 => false, 0 or 1 or 2 or 3 => true, _ => null };
        return new JsonObject { ["smb1ClientEnabled"] = enabled, ["services"] = services };
    }
}
