using System.Text.Json;
using Sikkerheit.Agent.Desktop;
using Sikkerheit.Agent.Status;

if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux()) return 2;
if (PosixStatusFile.EffectiveUid == 0) return 5;
var language = new[] { "LC_ALL", "LC_MESSAGES", "LANG" }.Select(Environment.GetEnvironmentVariable).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)) ?? "";
var locale = language.StartsWith("nn", StringComparison.OrdinalIgnoreCase) ? "nn" : "nb";
if (args.Length >= 2 && args[0] == "--locale" && args[1] is "nb" or "nn") { locale = args[1]; args = args[2..]; }
if (args is ["--status"])
{
    Console.WriteLine(JsonSerializer.Serialize(Presentation.Read(locale), new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    return 0;
}
if (args is ["--verify-model", var state] && new[] { "healthy", "retrying", "stopped", "stale", "enrollment", "scanning" }.Contains(state))
{
    Console.WriteLine(JsonSerializer.Serialize(Presentation.Read(locale, state), new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    return 0;
}
if (OperatingSystem.IsLinux() && args is ["--verify-ui", var output]) return LinuxDesktop.Verify(output);
if (OperatingSystem.IsLinux() && args is ["--verify-live", var liveOutput]) return LinuxDesktop.VerifyLive(locale, liveOutput);
if (args.Length != 0 && args is not ["--background"]) return 87;
if (!OperatingSystem.IsLinux()) return 2; // macOS uses the native AppKit wrapper, never a daemon-owned window.
return LinuxDesktop.Run(locale, args.Length == 1);
