using System.Text;
using System.Text.Json;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Linux;
using Sikkerheit.Agent.Linux;
using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Tests.Support;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

public sealed class LinuxCollectorsTests
{
    private static CollectorOutcome Collect(string id, LinuxExamples system) => LinuxCollectors.Create(system).Single(c => c.CheckId == id)
        .Collect(new CollectionContext(DateTimeOffset.UtcNow, null, CancellationToken.None));

    [Fact]
    public void Twelve_minimized_linux_facts_match_the_closed_schema()
    {
        var schemas = new ContractSchemas();
        foreach (var collector in LinuxCollectors.Create(new LinuxExamples()))
        {
            var outcome = collector.Collect(new CollectionContext(DateTimeOffset.UtcNow, null, CancellationToken.None));
            Assert.True(outcome.IsCollected, collector.CheckId);
            var observation = JsonSerializer.SerializeToElement(new { checkId = collector.CheckId, collectorVersion = "0.1.0",
                subject = new { type = "device" }, observedAt = "2026-10-24T08:00:00Z", collectionStatus = "collected", evidence = outcome.Evidence });
            Assert.Empty(schemas.ValidateStandalone("observation.schema.json", observation));
            Assert.DoesNotContain("alice", outcome.Evidence!.ToJsonString());
            Assert.DoesNotContain("/dev/", outcome.Evidence.ToJsonString());
            Assert.DoesNotContain("/private/", outcome.Evidence.ToJsonString());
        }
    }

    [Fact]
    public void Command_and_file_allowlists_reject_mutations_secrets_and_argument_injection()
    {
        Assert.True(LinuxSystem.Allowed("/usr/sbin/ufw", ["status"]));
        Assert.False(LinuxSystem.Allowed("/usr/sbin/ufw", ["disable"]));
        Assert.False(LinuxSystem.Allowed("/bin/sh", ["-c", "id"]));
        Assert.False(LinuxSystem.Allowed("/usr/sbin/sshd", ["-T\n-f/etc/other"]));
        Assert.False(LinuxSystem.Allowed("/usr/bin/systemctl", ["stop", "ssh.service"]));
        Assert.False(LinuxSystem.AllowedFile("/etc/shadow"));
        Assert.False(LinuxSystem.AllowedFile("/etc/ssh/ssh_host_ed25519_key"));
    }

    [Theory]
    [InlineData("0", false)] [InlineData("1", true)]
    public void Secure_boot_reads_the_value_after_four_attribute_bytes(string state, bool expected)
    {
        var system = new LinuxExamples { SecureBoot = [7, 0, 0, 0, byte.Parse(state)] };
        Assert.Equal(expected, Collect("LIN-007", system).Evidence!["enabled"]!.GetValue<bool>());
    }

    [Fact]
    public void Legacy_firmware_and_malformed_efi_are_unavailable_not_false()
    {
        Assert.False(Collect("LIN-007", new LinuxExamples { Efi = false }).IsCollected);
        Assert.False(Collect("LIN-007", new LinuxExamples { SecureBoot = [1] }).IsCollected);
        Assert.False(Collect("LIN-007", new LinuxExamples { SecureBoot = [0, 0, 0, 0, 2] }).IsCollected);
    }

    [Fact]
    [Invariant("INV-244")]
    public void Firewall_permission_denial_and_unknown_output_never_become_enabled()
    {
        var system = new LinuxExamples();
        system.Set("/usr/sbin/ufw", ["status"], 1, "Status: active", denied: true);
        Assert.Equal(ReasonCodes.PermissionDenied, Collect("LIN-003", system).ReasonCode);
        system.Set("/usr/sbin/ufw", ["status"], 0, "custom unknown state");
        Assert.False(Collect("LIN-003", system).IsCollected);
    }

    [Fact]
    public void Ssh_keeps_global_scope_and_rejects_unknown_security_values()
    {
        var system = new LinuxExamples(); var fact = Collect("LIN-004", system);
        Assert.Equal("global_defaults_only", fact.Evidence!["coverage"]!.GetValue<string>());
        system.Set("/usr/sbin/sshd", ["-T"], 0, "permitrootlogin maybe\npasswordauthentication yes");
        Assert.False(Collect("LIN-004", system).IsCollected);
    }

    [Fact]
    public void OpenSsh_legacy_without_password_is_the_same_restriction_as_prohibit_password()
    {
        var system = new LinuxExamples();
        system.Set("/usr/sbin/sshd", ["-T"], 0, "permitrootlogin without-password\npasswordauthentication yes\npubkeyauthentication yes\npermitemptypasswords no\nmaxauthtries 6");
        var fact = Collect("LIN-004",system);
        Assert.True(fact.IsCollected);
        Assert.Equal("prohibit-password",fact.Evidence!["permitRootLogin"]!.GetValue<string>());
    }

    [Fact]
    public void Overlay_or_missing_root_device_never_implies_unencrypted_root()
    {
        var system = new LinuxExamples();
        system.Set("/usr/bin/lsblk", ["--json", "--paths", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS"], 0, """{"blockdevices":[]}""");
        Assert.False(Collect("LIN-002", system).IsCollected);
    }

    [Theory]
    [InlineData("[Journal]\nStorage = volatile", "volatile")]
    [InlineData("[Journal]\nStorage=persistent\nStorage =", "unknown")]
    [InlineData("[Journal]\nStorage=persistent\nStorage = invalid", "unknown")]
    [InlineData("[Other]\nStorage=volatile\n[Journal]", "unknown")]
    public void Journal_storage_respects_whitespace_and_reports_ambiguous_values_as_unknown(string output, string expected)
    {
        var system = new LinuxExamples();
        system.Set("/usr/bin/systemd-analyze", ["cat-config", "systemd/journald.conf"], 0, output);
        var fact = Collect("LIN-012", system);
        Assert.True(fact.IsCollected);
        Assert.Equal(expected, fact.Evidence!["journalStorage"]!.GetValue<string>());
    }

    [Fact]
    public void Machine_id_is_local_and_enrollment_is_domain_separated()
    {
        var system = new LinuxExamples(); var raw = new LinuxIdentity(system).Read();
        var fingerprint = MachineFingerprint.Compute(Guid.NewGuid(), raw.ProductUuid, raw.MachineGuid);
        Assert.DoesNotContain(system.Files["/etc/machine-id"]!, fingerprint);
        var jwk = new PublicKeyJwk("x", "y");
        var linux = SignedStrings.Enroll("n", "r", "i", fingerprint, "software", jwk, "linux");
        Assert.StartsWith("sikkerheit-linux-enroll-v1\n", Encoding.UTF8.GetString(linux));
        Assert.NotEqual(linux, SignedStrings.Enroll("n", "r", "i", fingerprint, "software", jwk, "windows"));
        system.Files["/etc/machine-id"] = new string('0', 32);
        Assert.Throws<InvalidOperationException>(() => new LinuxIdentity(system).Read());
    }
}
