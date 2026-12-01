using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sikkerheit.MacNetworkLab;

internal sealed class LoopbackServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _connections = [];
    private readonly Task _accept;
    private readonly HttpMessageInvoker _backend;
    private int _requests;
    internal X509Certificate2 Certificate { get; set; }
    internal bool Offline { get; set; }
    internal bool Stall { get; set; }
    internal string? LoseAfterProcessingPath { get; set; }
    internal string? LastTlsProtocol { get; private set; }
    internal string? LastTransportFailure { get; private set; }
    internal int Requests => Volatile.Read(ref _requests);
    internal int Port { get; }
    internal Uri Origin => new($"https://127.0.0.1:{Port}/");
    internal Func<HttpRequestMessage, HttpResponseMessage?>? Response { get; set; }

    internal LoopbackServer(X509Certificate2 certificate, HttpMessageHandler backend)
    {
        Certificate = certificate;
        _backend = new HttpMessageInvoker(backend, disposeHandler: false);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _accept = AcceptAsync();
    }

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
                if (Offline) return;
                if (Stall) { await Task.Delay(Timeout.Infinite, timeout.Token); return; }
                await using var ssl = new SslStream(client.GetStream(), false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = Certificate, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ApplicationProtocols = [SslApplicationProtocol.Http11],
                }, timeout.Token);
                LastTlsProtocol = ssl.SslProtocol.ToString();
                var header = await ReadHeadersAsync(ssl, timeout.Token);
                var lines = header.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                var first = lines[0].Split(' ');
                if (first.Length != 3 || first[0] != "POST" || !first[1].StartsWith("/api/v1/agent/", StringComparison.Ordinal)) return;
                var headers = lines.Skip(1).Select(l => l.Split(':', 2)).Where(p => p.Length == 2)
                    .ToDictionary(p => p[0], p => p[1].Trim(), StringComparer.OrdinalIgnoreCase);
                var length = int.Parse(headers["Content-Length"], System.Globalization.CultureInfo.InvariantCulture);
                if (length < 0 || length > 262144) return;
                var body = new byte[length];
                await ssl.ReadExactlyAsync(body, timeout.Token);
                Interlocked.Increment(ref _requests);
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(Origin, first[1])) { Content = new ByteArrayContent(body) };
                foreach (var (key, value) in headers)
                    if (!request.Headers.TryAddWithoutValidation(key, value)) request.Content.Headers.TryAddWithoutValidation(key, value);
                using var reply = Response?.Invoke(request) ?? await _backend.SendAsync(request, timeout.Token);
                var bytes = await reply.Content.ReadAsByteArrayAsync(timeout.Token);
                var output = new StringBuilder($"HTTP/1.1 {(int)reply.StatusCode} Lab\r\nConnection: close\r\nContent-Length: {bytes.Length}\r\n");
                foreach (var (key, values) in reply.Headers.Concat(reply.Content.Headers))
                    if (!key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && !key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                        output.Append(key).Append(": ").Append(string.Join(",", values)).Append("\r\n");
                output.Append("\r\n");
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(output.ToString()), timeout.Token);
                if (LoseAfterProcessingPath == first[1])
                {
                    LoseAfterProcessingPath = null;
                    if (bytes.Length > 0) await ssl.WriteAsync(bytes.AsMemory(0, 1), timeout.Token);
                    await ssl.FlushAsync(timeout.Token);
                    return; // Truncated response after the server accepted the exact request bytes.
                }
                await ssl.WriteAsync(bytes, timeout.Token);
                await ssl.FlushAsync(timeout.Token);
            }
            catch (Exception e) when (e is IOException or AuthenticationException or OperationCanceledException or SocketException)
            {
                // Diagnostics contain exception types/messages only, never HTTP bodies or authorization headers.
                LastTransportFailure = e.ToString();
            }
        }
    }

    internal static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new List<byte>();
        var one = new byte[1];
        while (bytes.Count < 16384)
        {
            if (await stream.ReadAsync(one, ct) == 0) throw new IOException("Closed local connection");
            bytes.Add(one[0]);
            if (bytes.Count >= 4 && bytes[^4] == 13 && bytes[^3] == 10 && bytes[^2] == 13 && bytes[^1] == 10)
                return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new IOException("Local header too long");
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        await _accept;
        await Task.WhenAll(_connections);
        _backend.Dispose();
        _stop.Dispose();
    }
}
