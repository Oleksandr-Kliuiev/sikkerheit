using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class StandaloneUser
{
    internal static int Run(string config)
    {
        var value = JsonNode.Parse(File.ReadAllText(config))!;
        var id = value["identifier"]!.GetValue<string>();
        var folder = Path.GetDirectoryName(Path.GetFullPath(config))!;
        if (!Guid.TryParseExact(id, "N", out _) || folder != @"C:\Users\Public\SikkerheitUserLab-" + id
            || File.ReadAllText(Path.Combine(folder, "owner.txt")).Trim() != id)
            throw new InvalidDataException("Owned public fixture required");
        var identity = JsonSerializer.SerializeToNode(StandaloneIdentity.Capture())!;
        var sid = value["operatorSid"]!.GetValue<string>();
        var genuine = identity["primarySid"]!.GetValue<string>() == sid && identity["effectiveSid"]!.GetValue<string>() == sid
            && !identity["system"]!.GetValue<bool>() && !identity["administrator"]!.GetValue<bool>()
            && !identity["threadImpersonating"]!.GetValue<bool>() && !identity["restricted"]!.GetValue<bool>()
            && !identity["elevated"]!.GetValue<bool>() && identity["primaryTokenType"]!.GetValue<int>() == 1
            && identity["integritySid"]!.GetValue<string>() == "S-1-16-8192";
        JsonNode? access = null; string? failure = null; var code = 1;
        try
        {
            if (!genuine) throw new InvalidDataException("An unrestricted standard-user primary token, without impersonation, is required");
            var console = Console.Out;
            using var capture = new StringWriter(CultureInfo.InvariantCulture);
            try { Console.SetOut(capture); code = UserAccess.Run(config); }
            finally { Console.SetOut(console); }
            access = JsonNode.Parse(capture.ToString());
        }
        catch (Exception e) { failure = e.GetType().Name + ": " + e.Message; }
        var result = new { passed = genuine && code == 0, identity, access, failure,
            tokenControlOnly = value["tokenControlOnly"]?.GetValue<bool>() == true, at = DateTimeOffset.UtcNow };
        var output = Path.Combine(folder, "results", "user-result.json");
        File.WriteAllText(output + ".tmp", JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(output + ".tmp", output, overwrite: false);
        // Keep the actual user process alive for independent SYSTEM owner/logon-session checks.
        var until = Stopwatch.StartNew();
        var holdSeconds = value["rdpSession"]?.GetValue<bool>() == true ? 300 : 90;
        while (!File.Exists(Path.Combine(folder, "release.flag")) && until.Elapsed < TimeSpan.FromSeconds(holdSeconds)) Thread.Sleep(200);
        return genuine && code == 0 ? 0 : 1;
    }
}
