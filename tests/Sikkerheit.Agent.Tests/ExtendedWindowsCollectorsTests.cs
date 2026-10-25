using Sikkerheit.Agent.Collectors;

namespace Sikkerheit.Agent.Tests;

public sealed class ExtendedWindowsCollectorsTests
{
    private static readonly CollectionContext Context = new(DateTimeOffset.UtcNow, null, CancellationToken.None);

    [Theory]
    [InlineData("2.0, 0, 1.59", "2.0")]
    [InlineData("1.2, 2, 0", "1.2")]
    [InlineData("Not Supported", "unknown")]
    [InlineData("12.0", "unknown")]
    [InlineData(null, "unknown")]
    public void Tpm_version_uses_the_exact_first_spec_field(string? raw, string expected)
    {
        var result = new TpmCollector(new Tpm(new(true, true, true, raw))).Collect(Context);
        Assert.Equal(expected, result.Evidence!["specVersion"]!.GetValue<string>());
    }

    [Fact]
    public void Missing_tpm_has_no_invented_state()
    {
        var result = new TpmCollector(new Tpm(new(false, true, true, "2.0"))).Collect(Context);
        Assert.False(result.Evidence!["present"]!.GetValue<bool>());
        Assert.Null(result.Evidence["enabled"]);
        Assert.Null(result.Evidence["activated"]);
        Assert.Null(result.Evidence["specVersion"]);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, null)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void Rdp_preserves_unknown_nla_and_omits_it_when_disabled(bool enabled, bool? nla)
    {
        var result = new RdpSecurityCollector(new Rdp(new(enabled, nla))).Collect(Context);
        Assert.Equal(enabled, result.Evidence!["rdpEnabled"]!.GetValue<bool>());
        Assert.Equal(enabled ? nla : null, result.Evidence["nlaRequired"]?.GetValue<bool>());
    }

    private sealed class Tpm(TpmState value) : ITpmReader { public TpmState Read() => value; }
    private sealed class Rdp(RdpSecurityState value) : IRdpSecurityReader { public RdpSecurityState Read() => value; }
}
