using Sikkerheit.Agent.Collectors;

namespace Sikkerheit.Agent.Tests;

public sealed class CredentialProtectionEvidenceTests
{
    [Theory]
    [InlineData(true, false, null, "not_configured")]
    [InlineData(false, false, null, "unknown")]
    [InlineData(true, true, 0, "disabled")]
    [InlineData(true, true, 1, "uefi_lock")]
    [InlineData(true, true, 2, "without_uefi_lock")]
    [InlineData(true, true, 3, "unknown")]
    [InlineData(true, true, null, "unknown")]
    public void Registry_configuration_is_separate_from_runtime(bool readable, bool present, int? value, string mode)
    {
        var e = CredentialProtectionEvidence.Create(new(readable, present, value), new(true, false, null), null, 19045);
        Assert.Equal(mode, e["lsaProtectionMode"]!.GetValue<string>());
        Assert.Null(e["lsaProtectionRunning"]);
    }

    [Theory]
    [InlineData(4L, true)]
    [InlineData(4294967294L, false)]
    [InlineData(4294967295L, null)]
    [InlineData(0L, null)]
    [InlineData(3L, null)]
    [InlineData(99L, null)]
    [InlineData(null, null)]
    public void Only_explicit_lsa_and_none_levels_establish_runtime_state(long? level, bool? expected)
    {
        var e = CredentialProtectionEvidence.Create(new(true, true, 1), new(true, false, null), (uint?)level, 19045);
        Assert.Equal(expected, e["lsaProtectionRunning"]?.GetValue<bool>());
    }

    [Theory]
    [InlineData(true, false, null, 19045, false)]
    [InlineData(true, false, null, 9200, null)]
    [InlineData(false, false, null, 19045, null)]
    [InlineData(true, true, 0, 19045, false)]
    [InlineData(true, true, 1, 19045, true)]
    [InlineData(true, true, 2, 19045, null)]
    [InlineData(true, true, null, 19045, null)]
    public void Wdigest_default_requires_a_readable_value_namespace_and_supported_os(bool readable, bool present, int? value, int build, bool? expected)
    {
        var e = CredentialProtectionEvidence.Create(new(true, false, null), new(readable, present, value), null, build);
        Assert.Equal(expected, e["wdigestUseLogonCredential"]?.GetValue<bool>());
        Assert.Equal(4, e.Count);
    }
}
