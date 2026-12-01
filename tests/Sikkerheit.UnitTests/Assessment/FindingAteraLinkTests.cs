using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class FindingAteraLinkTests
{
    [Theory]
    [InlineData("http://app.atera.com/ticket/1")]
    [InlineData("https://app.atera.com.evil.test/ticket/1")]
    [InlineData("https://app.atera.com@evil.test/ticket/1")]
    [InlineData("https://user:password@app.atera.com/ticket/1")]
    [InlineData("https://app.atera.com:8443/ticket/1")]
    [InlineData("https://app.atera.com/ticket/1?token=secret")]
    [InlineData("https://app.atera.com/ticket/1#token")]
    [InlineData("https://app.atera.com/")]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://app.atera.com/\nticket/1")]
    [InlineData("https://app.atera.com\\ticket/1")]
    public void Unsafe_or_unscoped_urls_are_rejected(string url) =>
        Assert.Throws<ApiProblemException>(() => FindingAteraLink.Normalize(url));

    [Fact]
    public void Removal_and_canonical_https_reference_are_supported()
    {
        Assert.Null(FindingAteraLink.Normalize(null));
        Assert.Equal("https://app.atera.com/new/ticket/123", FindingAteraLink.Normalize("https://APP.ATERA.COM/new/ticket/123"));
        Assert.Throws<ApiProblemException>(() => FindingAteraLink.Normalize("https://app.atera.com/" + new string('a', 1000)));
    }
}
