namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Reviewed v1 template family: a match confirms exposure, an answered request without a match is negative evidence. A configuration entry still requires an explicit image approval.</summary>
internal static class ExternalNucleiProfile
{
    internal const string Version = "3.11.1";
    internal const string ToolSha256 = "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251";
    internal const string RulesRevision = "sha256:3d1b328dbb0d49b679970de059ea459541baf07cf7ff116b5b772370a0c9993b";
    internal static readonly IReadOnlySet<string> Checks = new HashSet<string>(StringComparer.Ordinal)
    { "sikkerheit-directory-index", "sikkerheit-git-head", "sikkerheit-docker-catalog" };

    internal static bool Matches(ExternalDnsApproval approval) => approval.ToolVersion == Version
        && approval.ToolSha256 == ToolSha256 && approval.RulesRevision == RulesRevision
        && approval.Checks.Count is >= 1 and <= 3 && approval.Checks.All(Checks.Contains);
}
