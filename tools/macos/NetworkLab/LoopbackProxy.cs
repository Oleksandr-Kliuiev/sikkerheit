using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sikkerheit.MacNetworkLab;

internal sealed class LoopbackProxy(int destinationPort, int? interceptedPort = null, X509Certificate2? certificate = null) : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private Task? _accept;
    private int _connects;
    internal string Mode { get; set; } = "tunnel";
    internal bool AuthorizationSeen { get; private set; }
    internal int Connects => Volatile.Read(ref _connects);
    internal Uri Origin => new($"{(certificate is null ? "http" : "https")}://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/");

    internal void Start() { _listener.Start(); _accept = AcceptAsync(); }
    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _connections.Add(HandleAsync(client));
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException) when (_stop.IsCancellationRequested) { }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            try
            {
                await using var ssl = certificate is null ? null : new SslStream(client.GetStream(), false);
                if (ssl is not null)
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = certificate, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        ApplicationProtocols = [SslApplicationProtocol.Http11],
                    }, timeout.Token);
                Stream stream = ssl is null ? client.GetStream() : ssl;
                var headers = await LoopbackServer.ReadHeadersAsync(stream, timeout.Token);
                // The proxy is incapable of reaching any external address, even with a malformed request.
                if (!headers.StartsWith($"CONNECT 127.0.0.1:{destinationPort} HTTP/1.1\r\n", StringComparison.Ordinal)) return;
                Interlocked.Increment(ref _connects);
                AuthorizationSeen |= headers.Split("\r\n").Any(h => h.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)
                    || h.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase));
                if (Mode == "drop") return;
                if (Mode == "stall") { await Task.Delay(Timeout.Infinite, timeout.Token); return; }
                if (Mode is "auth" or "refuse")
                {
                    var message = Mode == "auth" ? "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=lab" : "502 Bad Gateway";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {message}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), timeout.Token);
                    return;
                }
                using var upstream = new TcpClient();
                await upstream.ConnectAsync(IPAddress.Loopback, Mode == "intercept" ? interceptedPort!.Value : destinationPort, timeout.Token);
                await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), timeout.Token);
                var remote = upstream.GetStream();
                var upload = stream.CopyToAsync(remote, timeout.Token);
                var download = remote.CopyToAsync(stream, timeout.Token);
                await Task.WhenAny(upload, download);
                timeout.Cancel();
                try { await Task.WhenAll(upload, download); }
                catch (OperationCanceledException) { }
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or AuthenticationException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        if (_accept is not null) await _accept;
        await Task.WhenAll(_connections);
        _stop.Dispose();
    }
}
