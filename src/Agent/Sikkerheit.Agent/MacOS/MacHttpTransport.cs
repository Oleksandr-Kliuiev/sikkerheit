using System.Net;
using System.Security.Authentication;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Shared production composition. No certificate bypass, credentials in URLs, redirects or decompression.</summary>
public static class MacHttpTransport
{
    public static SocketsHttpHandler CreateHandler(AgentOptions options)
    {
        options.Validate();
        var origin = new Uri(options.ServerUrl);
        if (origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0 || origin.AbsolutePath != "/")
            throw new InvalidOperationException("Agent hostname requires an HTTPS root URL");
        if (options.Proxy is { } proxy && (!Uri.TryCreate(proxy, UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme is not ("http" or "https") || endpoint.UserInfo.Length != 0 || endpoint.AbsolutePath != "/" ||
            endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0))
            throw new InvalidOperationException("Use a public HTTP(S) proxy endpoint without embedded credentials");
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.None };
        // The tested macOS OS default still permits TLS 1.0/1.1. Enforce the agent's minimum explicitly.
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        if (options.Proxy is not null) handler.Proxy = new WebProxy(options.Proxy);
        return handler;
    }

    public static HttpClient CreateClient(AgentOptions options) => new(CreateHandler(options))
    {
        BaseAddress = new Uri(options.ServerUrl), Timeout = TimeSpan.FromSeconds(100),
    };
}
