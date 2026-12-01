using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

public sealed class AgentOptionsTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void Empty_MSI_proxy_uses_system_settings(string? proxy)
    {
        var options = new AgentOptions { ServerUrl = "https://agent.invalid", Proxy = proxy };
        options.Validate();
        Assert.Null(options.Proxy);
        options.Proxy = "http://127.0.0.1:8080";
        options.Validate();
        Assert.Equal("http://127.0.0.1:8080", options.Proxy);
        options.Proxy = proxy;
        options.Validate();
        Assert.Null(options.Proxy);
    }
}
