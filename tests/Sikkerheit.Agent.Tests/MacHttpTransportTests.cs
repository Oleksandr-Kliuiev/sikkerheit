using System.Net;
using System.Security.Authentication;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

public sealed class MacHttpTransportTests
{
    [Fact]
    public void Production_transport_keeps_system_TLS_validation_and_refuses_redirects()
    {
        using var handler = MacHttpTransport.CreateHandler(new AgentOptions { ServerUrl = "https://agent.lab.invalid" });
        Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);
        Assert.Null(handler.SslOptions.CertificateChainPolicy);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, handler.SslOptions.EnabledSslProtocols);
        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.Null(handler.Credentials);
        Assert.Null(handler.DefaultProxyCredentials);
    }

    [Theory]
    [InlineData("http://agent.lab.invalid")]
    [InlineData("https://user:secret@agent.lab.invalid")]
    [InlineData("https://agent.lab.invalid/path")]
    [InlineData("https://agent.lab.invalid/?key=x")]
    [InlineData("https://agent.lab.invalid/#secret")]
    public void Non_origin_or_secret_bearing_server_URL_is_refused(string server) =>
        Assert.Throws<InvalidOperationException>(() => MacHttpTransport.CreateHandler(new AgentOptions { ServerUrl = server }));

    [Theory]
    [InlineData("http://user:secret@proxy.invalid")]
    [InlineData("http://proxy.invalid/route")]
    [InlineData("http://proxy.invalid/?key=x")]
    [InlineData("http://proxy.invalid/#secret")]
    [InlineData("file:///tmp/proxy")]
    public void Proxy_configuration_cannot_embed_credentials_or_paths(string proxy) =>
        Assert.Throws<InvalidOperationException>(() => MacHttpTransport.CreateHandler(new AgentOptions
            { ServerUrl = "https://agent.lab.invalid", Proxy = proxy }));

    [Fact]
    public void Explicit_proxy_is_configured_without_credentials()
    {
        using var handler = MacHttpTransport.CreateHandler(new AgentOptions
            { ServerUrl = "https://agent.lab.invalid", Proxy = "http://proxy.lab.invalid:3128" });
        Assert.Equal("http://proxy.lab.invalid:3128/", handler.Proxy!.GetProxy(new Uri("https://agent.lab.invalid"))!.ToString());
        Assert.Null(handler.Proxy.Credentials);
    }
}
