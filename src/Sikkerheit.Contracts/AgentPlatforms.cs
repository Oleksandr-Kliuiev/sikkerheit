namespace Sikkerheit.Contracts;

/// <summary>Platform is fixed at enrollment; a Mac never evaluates Windows checks or vice versa.</summary>
public static class AgentPlatforms
{
    public const string Windows = "windows";
    public const string MacOS = "macos";
    public const string Linux = "linux";

    public static bool Owns(string platform, string checkId) => platform switch
    {
        Windows => checkId.StartsWith("WIN-", StringComparison.Ordinal),
        MacOS => checkId.StartsWith("MAC-", StringComparison.Ordinal),
        Linux => checkId.StartsWith("LIN-", StringComparison.Ordinal),
        _ => false,
    };

    public static IEnumerable<string> Checks(string platform) =>
        Catalog.Checks.Where(c => c.Source == "agent" && Owns(platform, c.CheckId)).Select(c => c.CheckId);
}
