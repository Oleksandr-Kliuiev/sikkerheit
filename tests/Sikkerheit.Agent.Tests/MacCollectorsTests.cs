using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.Agent.Tests;

public sealed class MacCollectorsTests
{
    [Fact]
    [Invariant("INV-210")]
    public void Unrecognized_transitional_or_denied_output_never_reports_enabled()
    {
        foreach (var output in new[] { "", "FileVault is On.\nEncryption in progress", "FileVault is On", "enabled", "System Integrity Protection status: unknown (Custom Configuration)." })
        {
            Assert.False(MacCollectors.Boolean(new(0, output), "FileVault is On.", "FileVault is Off.").IsCollected);
            Assert.False(MacCollectors.Firewall(new(0, output)).IsCollected);
        }
        Assert.False(MacCollectors.Boolean(new(1, "FileVault is On."), "FileVault is On.", "FileVault is Off.").IsCollected);
    }

    [Theory]
    [InlineData(0, "FileVault is On.", true)]
    [InlineData(0, "FileVault is Off.", false)]
    [InlineData(1, "FileVault is Off.", false)]
    public void Exact_known_FileVault_states(int code, string output, bool expected) =>
        Assert.Equal(expected, MacCollectors.Boolean(new(code, output), "FileVault is On.", "FileVault is Off.").Evidence!["enabled"]!.GetValue<bool>());

    [Fact]
    public void Administrative_account_names_are_not_in_evidence()
    {
        var result = MacCollectors.Administrators(new(0, "GroupMembership: localuser anotheruser localuser"));
        Assert.Equal(2, result.Evidence!["count"]!.GetValue<int>());
        Assert.DoesNotContain("localuser", result.Evidence.ToJsonString());
        Assert.False(MacCollectors.Administrators(new(0, "GroupMembership: unexpected:value")).IsCollected);
        Assert.False(MacCollectors.Administrators(new(1, "GroupMembership: user")).IsCollected);
    }

    [Fact]
    public void Command_allowlist_rejects_mutations_and_extra_arguments()
    {
        Assert.True(MacCommands.IsAllowed("/usr/sbin/spctl", ["--status"]));
        Assert.False(MacCommands.IsAllowed("/usr/sbin/spctl", ["--master-disable"]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/defaults", ["write", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload", "0"]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/fdesetup", ["status", "--extra"]));
    }

    [Fact]
    public void Hardware_identity_requires_a_real_uuid_and_is_canonical()
    {
        var identity = new MacIdentity(new Commands("\"IOPlatformUUID\" = \"12345678-ABCD-4567-8901-123456789ABC\""));
        var raw = identity.Read();
        Assert.Contains("12345678-abcd-4567-8901-123456789abc", raw.ToString());
        Assert.Throws<InvalidOperationException>(() => new MacIdentity(new Commands("\"IOPlatformUUID\" = \"00000000-0000-0000-0000-000000000000\"")).Read());
        Assert.Null(identity.Resolve());
    }

    [Fact]
    public void Enrollment_signature_domain_binds_platform()
    {
        var key = new PublicKeyJwk("x", "y");
        var windows = SignedStrings.Enroll("nonce", "request", "installation", "fingerprint", "software", key);
        var mac = SignedStrings.Enroll("nonce", "request", "installation", "fingerprint", "software", key, "macos");
        Assert.NotEqual(windows, mac);
        Assert.StartsWith("sikkerheit-macos-enroll-v1", System.Text.Encoding.UTF8.GetString(mac));
    }

    private sealed class Commands(string output) : IMacCommands
    {
        public MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments) => new(0, output);
    }
}
