using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Windows;

// A disposable native comparison process. Does not load service configuration, identity or private queue.
if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64
    || RuntimeInformation.ProcessArchitecture != Architecture.X64
    || WindowsIdentity.GetCurrent().User?.Value != "S-1-5-18")
{
    Console.Error.WriteLine("native_x64_system_reference_required");
    return 1;
}

var readers = WindowsReaderFactory.Create();
var checks = new JsonArray();
foreach (var id in new[] { "WIN-014", "WIN-017", "WIN-018", "WIN-019", "WIN-022", "WIN-023", "WIN-025" })
{
    JsonObject? evidence = null;
    string? reason = null;
    var observed = DateTimeOffset.UtcNow;
    try
    {
        evidence = id == "WIN-014" ? new JsonObject { ["smb1ServerEnabled"] = readers.Smb1Server.ReadEnabled() }
            : readers.SecurityFacts.Read(id);
    }
    catch (Exception error) { reason = CollectorErrors.Reason(error); }
    checks.Add(new JsonObject
    {
        ["checkId"] = id, ["collectionStatus"] = evidence is null ? "unavailable" : "collected",
        ["reasonCode"] = reason, ["observedAt"] = observed.ToString("O"), ["evidence"] = evidence,
    });
}
var assembly = typeof(WindowsReaderFactory).Assembly;
using var file = File.OpenRead(assembly.Location);
Console.WriteLine(JsonSerializer.Serialize(new
{
    schemaVersion = "sikkerheit-windows-native-reference-v2", processArchitecture = "x64", localSystem = true,
    collectorAssemblySha256 = Convert.ToHexStringLower(SHA256.HashData(file)),
    identityBound = false, installedServiceChanged = false, checks,
}));
return checks.Any(row => row!["collectionStatus"]!.GetValue<string>() != "collected") ? 2 : 0;
