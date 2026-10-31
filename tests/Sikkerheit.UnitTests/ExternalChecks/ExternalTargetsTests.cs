using System.Net;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalTargetsTests
{
    [Theory]
    [InlineData("EXAMPLE.TEST.", "example.test")]
    [InlineData("blåbær.example", "xn--blbr-roah.example")]
    [InlineData("xn--blbr-roah.example", "xn--blbr-roah.example")]
    public void Domain_identity_is_canonical(string value, string canonical)
    {
        var target = ExternalTarget.Create("domain", value, null, null);
        Assert.Equal(canonical, target.Host);
        Assert.Null(target.Port);
        Assert.Null(target.Service);
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("https://example.test")]
    [InlineData("example.test:443")]
    [InlineData("user@example.test")]
    [InlineData("*.example.test")]
    [InlineData("example..test")]
    [InlineData("example.test..")]
    [InlineData("-example.test")]
    [InlineData("example-.test")]
    [InlineData("example_test.test")]
    [InlineData("example.123")]
    [InlineData(" example.test")]
    [InlineData("example.test/path")]
    [InlineData("example.test\n")]
    [InlineData("exam\u200bple.test")]
    [InlineData("127.0.0.1")]
    [InlineData("[::1]")]
    public void Invalid_domain_is_rejected_without_echoing_input(string value)
    {
        var error = Assert.Throws<ExternalValidationException>(() => ExternalTarget.Create("domain", value, null, null));
        Assert.Equal("invalid_target", error.Message);
    }

    [Fact]
    public void Domain_cannot_smuggle_service_fields()
    {
        Assert.Throws<ExternalValidationException>(() => ExternalTarget.Create("domain", "example.test", "https", 443));
    }

    [Theory]
    [InlineData(null, 443)]
    [InlineData("https", 0)]
    [InlineData("https", 65536)]
    [InlineData("file", 443)]
    [InlineData("HTTPS", 443)]
    public void Service_requires_an_explicit_supported_protocol_and_port(string? service, int port)
    {
        Assert.Throws<ExternalValidationException>(() => ExternalTarget.Create("service", "example.test", service, port));
    }

    [Fact]
    public void Service_keeps_hostname_identity_and_explicit_port()
    {
        Assert.Equal(new ExternalTarget("service", "example.test", "https", 8443),
            ExternalTarget.Create("service", "EXAMPLE.TEST", "https", 8443));
        Assert.Equal("8.8.8.8", ExternalTarget.Create("service", "::ffff:8.8.8.8", "tls", 443).Host);
        Assert.Throws<ExternalValidationException>(() => ExternalTarget.Create("service", "fe80::1%1", "ssh", 22));
    }

    [Theory]
    [InlineData("0.1.2.3")]
    [InlineData("10.0.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("100.127.255.255")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.1")]
    [InlineData("192.0.0.9")]
    [InlineData("192.0.2.1")]
    [InlineData("192.88.99.1")]
    [InlineData("198.18.0.1")]
    [InlineData("198.19.255.255")]
    [InlineData("198.51.100.1")]
    [InlineData("203.0.113.1")]
    [InlineData("224.0.0.1")]
    [InlineData("240.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("64:ff9b::a00:1")]
    [InlineData("fc00::1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("2001::1")]
    [InlineData("2001:db8::1")]
    [InlineData("2002:a00:1::1")]
    [InlineData("3fff::1")]
    public void External_policy_rejects_special_use_and_tunnel_destinations(string value)
        => Assert.False(ExternalNetwork.IsPublicUnicast(IPAddress.Parse(value)));

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.1")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.1")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("2001:4860:4860::8888")]
    public void External_policy_accepts_public_unicast(string value)
        => Assert.True(ExternalNetwork.IsPublicUnicast(IPAddress.Parse(value)));

    [Fact]
    public void Resolution_rejects_empty_mixed_or_excessive_answers()
    {
        Assert.Throws<ExternalValidationException>(() => ExternalNetwork.PinPublicAddresses([]));
        Assert.Throws<ExternalValidationException>(() => ExternalNetwork.PinPublicAddresses(
            [IPAddress.Parse("8.8.8.8"), IPAddress.Loopback]));
        Assert.Throws<ExternalValidationException>(() => ExternalNetwork.PinPublicAddresses(
            Enumerable.Range(1, 17).Select(n => IPAddress.Parse($"8.8.8.{n}"))));
    }

    [Fact]
    public void Connection_cannot_change_the_pinned_destination()
    {
        var pinned = ExternalNetwork.PinPublicAddresses([IPAddress.Parse("8.8.8.8"), IPAddress.Parse("::ffff:8.8.8.8")]);
        Assert.Single(pinned);
        ExternalNetwork.RequirePinnedAddress(IPAddress.Parse("::ffff:8.8.8.8"), pinned);
        Assert.Throws<ExternalValidationException>(() =>
            ExternalNetwork.RequirePinnedAddress(IPAddress.Parse("1.1.1.1"), pinned));
        Assert.Throws<ExternalValidationException>(() =>
            ExternalNetwork.RequirePinnedAddress(IPAddress.Parse("127.0.0.1"), pinned));
    }
}
