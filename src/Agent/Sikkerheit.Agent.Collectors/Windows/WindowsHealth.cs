using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors.Mapping;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal static class WindowsHealth
{
    private const string Cim = @"root\cimv2";
    private const string BatteryScope = @"root\wmi";

    private static long Number(ManagementBaseObject row, string key) =>
        row[key] is { } n ? Convert.ToInt64(n, CultureInfo.InvariantCulture) : -1;

    public static JsonObject Disk()
    {
        var drives = Wmi.Select(@"root\Microsoft\Windows\Storage", "SELECT HealthStatus FROM MSFT_PhysicalDisk",
            row => Number(row, "HealthStatus"), requireProvider: true);
        if (drives.Count is 0 or > 1024) throw new CollectorException(ReasonCodes.Unsupported, "No disk health provider");
        // Windows Storage exposes the provider's aggregate state, including NVMe where the driver supports it.
        var status = drives.Contains(2) ? "failed" : drives.Contains(1) ? "warning"
            : drives.All(n => n == 0) ? "healthy" : "unknown";
        return new() { ["status"] = status, ["drives"] = drives.Count };
    }

    public static JsonObject Battery()
    {
        var batteries = Wmi.Select(Cim, "SELECT DeviceID FROM Win32_Battery", _ => true, requireProvider: true);
        if (batteries.Count == 0) return DeviceHealth.Battery(false, null);
        var design = Wmi.Select(BatteryScope, "SELECT InstanceName,DesignedCapacity FROM BatteryStaticData",
            r => (Name: r["InstanceName"] as string, Capacity: Number(r, "DesignedCapacity")), requireProvider: true);
        var full = Wmi.Select(BatteryScope, "SELECT InstanceName,FullChargedCapacity FROM BatteryFullChargedCapacity",
            r => (Name: r["InstanceName"] as string, Capacity: Number(r, "FullChargedCapacity")), requireProvider: true);
        var capacities = (from d in design where !string.IsNullOrWhiteSpace(d.Name)
                          join f in full on d.Name equals f.Name select DeviceHealth.Capacity(f.Capacity, d.Capacity)).ToArray();
        return DeviceHealth.Battery(true, capacities.Length == batteries.Count && capacities.All(n => n.HasValue)
            ? capacities.Min() : null);
    }

    public static JsonObject Defender()
    {
        var rows = Wmi.Select(@"root\Microsoft\Windows\Defender",
            "SELECT AntivirusEnabled,QuickScanEndTime,FullScanEndTime FROM MSFT_MpComputerStatus",
            r => new JsonObject
            {
                ["enabled"] = r["AntivirusEnabled"] as bool?,
                ["lastScanAt"] = Iso.FormatOrNull(new[] { Wmi.Date(r["QuickScanEndTime"]), Wmi.Date(r["FullScanEndTime"]) }.Max()),
            }, requireProvider: true);
        return rows.Count == 1 ? rows[0] : throw new CollectorException(ReasonCodes.Unsupported, "Missing Defender state");
    }

    private static readonly string[] ServiceNames = ["Winmgmt", "EventLog", "Schedule", "VeeamEndpointBackupSvc", "VeeamBackupSvc", "VSS", "W32Time"];

    public static JsonObject Services()
    {
        var services = Wmi.Select(Cim, "SELECT Name,State FROM Win32_Service WHERE StartMode='Auto'",
            r => (Name: r["Name"] as string, State: r["State"] as string), requireProvider: true);
        var present = (from name in ServiceNames
                       from s in services
                       where string.Equals(name, s.Name, StringComparison.OrdinalIgnoreCase)
                       select (name, s.State)).ToList();
        if (present.Count == 0 || present.Any(s => s.State is not ("Running" or "Stopped")))
            throw new CollectorException(ReasonCodes.TemporaryError, "No stable service state");
        return new()
        {
            ["checked"] = present.Count,
            ["stopped"] = new JsonArray(present.Where(s => s.State == "Stopped").Select(s => (JsonNode?)s.name).ToArray()),
        };
    }

    public static JsonObject Certificates()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var bindings = CertificateBindings.Read();
        var bound = 0;
        DateTimeOffset? boundExpiry = null;
        var checkedCount = 0;
        DateTimeOffset? earliest = null;
        foreach (var certificate in store.Certificates)
        {
            using (certificate)
            {
                if (!certificate.HasPrivateKey) continue;
                var expiry = new DateTimeOffset(certificate.NotAfter);
                if (earliest is null || expiry < earliest) earliest = expiry;
                checkedCount++;
                if (!bindings.Contains(certificate.Thumbprint)) continue;
                bound++;
                if (boundExpiry is null || expiry < boundExpiry) boundExpiry = expiry;
            }
        }
        return new()
        {
            ["checked"] = checkedCount, ["earliestExpiry"] = Iso.FormatOrNull(earliest),
            ["boundCount"] = bound, ["boundExpiry"] = Iso.FormatOrNull(boundExpiry),
        };
    }

    public static JsonObject Hardware() => Wmi.Select(Cim,
        "SELECT TotalPhysicalMemory,NumberOfLogicalProcessors,Model FROM Win32_ComputerSystem",
        r => DeviceHealth.Hardware(Number(r, "TotalPhysicalMemory"), (int)Number(r, "NumberOfLogicalProcessors"), r["Model"] as string),
        requireProvider: true).Single();
}
