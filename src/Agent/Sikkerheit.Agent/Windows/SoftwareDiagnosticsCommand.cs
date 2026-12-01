using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Windows;

namespace Sikkerheit.Agent.Windows;

/// <summary>Explicit registry-only export of the same WIN-015 evidence used by scheduled scans.</summary>
public static class SoftwareDiagnosticsCommand
{
    public static int Run(string[] args)
    {
        if (args.Length != 1 || args[0] != "--diagnose-software")
        {
            Console.Error.WriteLine("invalid_software_diagnostic_arguments");
            return 1;
        }
        JsonObject report;
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != RuntimeInformation.ProcessArchitecture
            || RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
            report = Build(null, "unavailable", "native_windows_64_required", DateTimeOffset.UtcNow);
        else
        {
            try
            {
                report = Build(WindowsReaderFactory.Create().SecurityFacts.Read("WIN-015"), "collected", null, DateTimeOffset.UtcNow);
            }
            catch
            {
                // Registry errors may include usernames/paths. Never serialize their messages.
                report = Build(null, "error", "software_inventory_failed", DateTimeOffset.UtcNow);
            }
        }
        Console.WriteLine(report.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return report["collectionStatus"]!.GetValue<string>() == "collected"
            && report["evidence"]?["complete"]?.GetValue<bool>() == true ? 0 : 2;
    }

    public static JsonObject Build(JsonObject? evidence, string status, string? reason, DateTimeOffset capturedAt)
    {
        if (status is not ("collected" or "unavailable" or "error")
            || (status == "collected") != (evidence is not null)
            || status == "collected" && reason is not null
            || status != "collected" && reason is not ("native_windows_64_required" or "software_inventory_failed"))
            throw new ArgumentException("Invalid software diagnostic state");
        return new JsonObject
        {
            ["schemaVersion"] = "sikkerheit-windows-software-diagnostic-v1",
            ["capturedAt"] = capturedAt.ToUniversalTime(),
            ["platform"] = "windows",
            ["checkId"] = "WIN-015",
            ["collectionStatus"] = status,
            ["reasonCode"] = reason,
            ["evidence"] = evidence?.DeepClone(),
            // This export has no organization or device identity. The operator must supply reviewed bindings.
            ["identityBound"] = false,
            ["allUserProfilesCovered"] = false,
        };
    }
}
