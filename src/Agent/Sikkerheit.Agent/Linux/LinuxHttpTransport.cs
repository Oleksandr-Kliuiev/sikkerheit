using System.Net;
using System.Security.Authentication;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Linux;

public static class LinuxHttpTransport
{
    public static SocketsHttpHandler CreateHandler(AgentOptions options)
    {
        options.Validate();
        var origin = new Uri(options.ServerUrl);
        if (origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0 || origin.AbsolutePath != "/")
            throw new InvalidOperationException("Linux agent requires an HTTPS root URL");
        if (options.Proxy is { } proxy && (!Uri.TryCreate(proxy, UriKind.Absolute, out var endpoint)
            || endpoint.Scheme is not ("http" or "https") || endpoint.UserInfo.Length != 0 || endpoint.AbsolutePath != "/"
            || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0))
            throw new InvalidOperationException("Linux proxy requires an HTTP(S) origin without credentials");
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        if (options.Proxy is not null) handler.Proxy = new WebProxy(options.Proxy);
        return handler;
    }
    public static HttpClient CreateClient(AgentOptions options) => new(CreateHandler(options))
    { BaseAddress = new Uri(options.ServerUrl), Timeout = TimeSpan.FromSeconds(100) };
}
