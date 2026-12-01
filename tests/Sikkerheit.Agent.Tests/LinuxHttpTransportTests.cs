using System.Security.Authentication;
using Sikkerheit.Agent.Linux;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

public sealed class LinuxHttpTransportTests
{
    [Fact]
    public void Transport_keeps_os_trust_requires_tls12_and_disables_redirects()
    {
        using var handler = LinuxHttpTransport.CreateHandler(new AgentOptions { ServerUrl = "https://agent.example.invalid/" });
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, handler.SslOptions.EnabledSslProtocols);
        Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);
        Assert.False(handler.AllowAutoRedirect);
    }

    [Theory]
    [Invariant("INV-246")]
    [InlineData("https://user:secret@agent.invalid/")]
    [InlineData("https://agent.invalid/path")]
    [InlineData("https://agent.invalid/?token=secret")]
    public void Url_credentials_and_non_origin_endpoints_are_rejected(string origin) =>
        Assert.Throws<InvalidOperationException>(() => LinuxHttpTransport.CreateHandler(new AgentOptions { ServerUrl = origin }));
}
