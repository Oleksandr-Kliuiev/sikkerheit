using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;

[assembly: SupportedOSPlatform("windows")]

namespace Sikkerheit.WindowsSecurityProbe;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            if (!OperatingSystem.IsWindows() || args.Length < 2) return 2;
            if (args[0] == "user") return UserAccess.Run(args[1]);
            if (args[0] == "standalone-user") return StandaloneUser.Run(args[1]);
            if (args[0] == "caller-identity") { Console.WriteLine(JsonSerializer.Serialize(StandaloneIdentity.Capture())); return 0; }
            if (args[0] == "rdp-sessions") { Console.WriteLine(JsonSerializer.Serialize(RdpSessions.Snapshot())); return 0; }
            var root = Guard(args[1]);
            switch (args[0])
            {
                case "api": await AuditApi.Run(root); return 0;
                case "seed-agent-key": return AuditApi.SeedAgent(root);
                case "restricted": return NativeToken.Run(root, int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture));
                case "restricted-control": return NativeToken.Run(root, int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture), controlOnly: true);
                case "com-server": return NativeCom.Server(root);
                case "com-smoke": return NativeCom.Smoke(root);
                case "com-preflight": return NativeCom.Preflight(root);
                case "fault-service": return FaultService.Run(root);
                case "cleanup-fault-key": return FaultService.CleanupKey(root);
                case "claim-fault-key": return FaultService.ClaimKey(root);
                case "audit-policy": return AuditPolicy.Apply(root);
                case "restore-audit": return AuditPolicy.Restore(root);
                case "audit": return LogAudit.Run(root);
                case "postflight": return SecurityPostflight.Run(root);
                case "wait-exit": return NativeToken.WaitExit(root, int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture));
                case "wait-exit-control": return NativeToken.ExitControl(root);
                case "exit-one-control": await Task.Delay(1500); Environment.Exit(1); return 1;
                case "standalone-preflight": return StandaloneMaterial.Preflight(root);
                case "standalone-seed": return StandaloneMaterial.Seed(root);
                case "power-seed": return PowerMaterial.Seed(root);
                case "power-snapshot": return PowerMaterial.Snapshot(root);
                case "standalone-material-cleanup": return StandaloneMaterial.Cleanup(root);
                case "start-standard-control": return StandardUserTask.StartControl(root);
                case "run-standard-user": return StandardUserTask.RunFull(root);
                case "remove-standard-task": return StandardUserTask.RemoveTask(root);
                case "remove-standard-account": return LabAccount.Remove(root);
                case "standalone-postflight": return StandaloneMaterial.Postflight(root);
                case "remove-standard-profile": return LabProfile.Remove(root);
                case "create-rdp-account": return RdpAccount.Create(root);
                case "restore-rdp-console": return RdpSessions.Restore(root);
                default: return 2;
            }
        }
        catch (Exception e)
        {
            // No request bodies, configuration values or credentials in diagnostic output.
            Console.Error.WriteLine(e.GetType().Name + ": " + e.Message);
            return 1;
        }
    }

    internal static string Guard(string path)
    {
        var root = Path.GetFullPath(path);
        var profile = Profile(root);
        var id = profile["identifier"]!.GetValue<string>();
        if (!Guid.TryParseExact(id, "N", out _) || root != @"C:\ProgramData\SikkerheitLabAccess\vps-v2-" + id
            || File.ReadAllText(Path.Combine(root, "owner.txt")).Trim() != id
            || !WindowsIdentity.GetCurrent().IsSystem
            || System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture != System.Runtime.InteropServices.Architecture.X64)
            throw new InvalidDataException("Owned native x64 SYSTEM lab required");
        return root;
    }

    internal static JsonObject Profile(string root) => JsonNode.Parse(File.ReadAllText(Path.Combine(root, "profile.json")))!.AsObject();
    internal static void Save(string root, string name, object value)
    {
        var file = Path.Combine(root, name + ".json");
        var temp = file + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, file, overwrite: true);
    }
}
