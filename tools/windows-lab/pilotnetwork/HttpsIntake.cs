using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sikkerheit.PilotNetwork;

/// <summary>Only IPv4 loopback, four concurrent clients, one bounded POST per connection.</summary>
internal sealed class HttpsIntake : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<int, (TcpClient Client, Task Work)> _connections = [];
    private readonly SemaphoreSlim _slots = new(4);
    private readonly X509Certificate2 _certificate;
    private readonly LabProtocol _protocol;
    private readonly string _permittedHost;
    private readonly Task _accept;
    private int _number, _disposed;
    private int _tls, _closed, _failures;
    internal int Port { get; }
    internal Uri Origin => new($"https://127.0.0.1:{Port}/");
    internal object TransportSnapshot => new { tlsConnections = _tls, closedConnections = _closed, transportFailures = _failures, activeConnections = _connections.Count, maximumConnections = 4 };

    internal HttpsIntake(X509Certificate2 certificate, LabProtocol protocol, int port = 0,
        string permittedHost = "agent.sikkerheit.vardahei.tech")
    {
        if (!certificate.HasPrivateKey || port is < 0 or > 65535 || (port > 0 && port < 1024)) throw new ArgumentException("TLS/private lab port required");
        _certificate = certificate; _protocol = protocol; _permittedHost = permittedHost;
        _listener = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
        _listener.Start(8); Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _accept = AcceptAsync();
    }
    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient? unpublished = null; var slotOwned = false;
                try
                {
                    unpublished = await _listener.AcceptTcpClientAsync(_stop.Token);
                    if (unpublished.Client.RemoteEndPoint is not IPEndPoint endpoint || !IPAddress.IsLoopback(endpoint.Address)) continue;
                    if (!await _slots.WaitAsync(0, _stop.Token)) continue;
                    slotOwned = true;
                    var client = unpublished; var id = Interlocked.Increment(ref _number);
                    var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    var work = HandleAsync(client, ready.Task);
                    _connections[id] = (client, work);
                    // Publish only after the dictionary owns both resources; cancellation before
                    // this point always disposes the accepted socket and any acquired slot.
                    unpublished = null; slotOwned = false; ready.SetResult();
                    _ = work.ContinueWith(_ => { _connections.TryRemove(id, out var removed); removed.Client?.Dispose(); _slots.Release(); }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                }
                finally { unpublished?.Dispose(); if (slotOwned) _slots.Release(); }
            }
        }
        catch (Exception e) when (_stop.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }
    private async Task HandleAsync(TcpClient client, Task ready)
    {
        await ready;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            await using var ssl = new SslStream(client.GetStream(), false);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _certificate, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = [SslApplicationProtocol.Http11], ClientCertificateRequired = false,
            }, timeout.Token);
            Interlocked.Increment(ref _tls);
            var request = await ReadRequest(ssl, timeout.Token);
            var reply = _protocol.Handle(request);
            if (reply.Status == 0) return;
            var head = Encoding.ASCII.GetBytes($"HTTP/1.1 {reply.Status} Lab\r\nContent-Type: application/json\r\nContent-Length: {reply.Body.Length}\r\nConnection: close\r\n\r\n");
            await ssl.WriteAsync(head, timeout.Token);
            if (reply.DropAfterCommit)
            {
                if (reply.Body.Length > 0) await ssl.WriteAsync(reply.Body.AsMemory(0, 1), timeout.Token);
                await ssl.FlushAsync(timeout.Token);
                return; // Intentionally incomplete HTTP body after durable acceptance, never a simulated success.
            }
            await ssl.WriteAsync(reply.Body, timeout.Token); await ssl.FlushAsync(timeout.Token);
        }
        catch (Exception e) when (e is IOException or AuthenticationException or OperationCanceledException or SocketException or ArgumentException or FormatException or InvalidOperationException)
        { Interlocked.Increment(ref _failures); } // Types/counters only, no header/body/exception-message logs.
        finally { Interlocked.Increment(ref _closed); }
    }
    private async Task<WireRequest> ReadRequest(Stream stream, CancellationToken ct)
    {
        var bytes = new byte[16384]; var count = 0; var one = new byte[1];
        while (count < bytes.Length)
        {
            if (await stream.ReadAsync(one, ct) == 0) throw new IOException();
            bytes[count++] = one[0];
            if (count >= 4 && bytes[count - 4] == 13 && bytes[count - 3] == 10 && bytes[count - 2] == 13 && bytes[count - 1] == 10) break;
        }
        if (count == bytes.Length || bytes.AsSpan(0, count).ToArray().Any(b => b is not (13 or 10) && b is < 32 or > 126)) throw new ArgumentException("Header bound");
        var lines = Encoding.ASCII.GetString(bytes, 0, count).Split("\r\n", StringSplitOptions.None);
        var first = lines[0].Split(' ');
        if (first.Length != 3 || first[0] != "POST" || first[2] != "HTTP/1.1" || !first[1].StartsWith("/api/v1/agent/", StringComparison.Ordinal) || first[1].Contains('?') || first[1].Length > 150) throw new ArgumentException("Closed route");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1).Where(line => line.Length > 0))
        {
            var colon = line.IndexOf(':');
            if (colon < 1 || char.IsWhiteSpace(line[0]) || !headers.TryAdd(line[..colon], line[(colon + 1)..].Trim())) throw new ArgumentException("Duplicate or invalid header");
        }
        if (headers.ContainsKey("Transfer-Encoding") || headers.ContainsKey("Content-Encoding") ||
            !headers.TryGetValue("Content-Length", out var lengthText) || !int.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out var length) || length is < 1 or > Wire.MaxBody ||
            !headers.GetValueOrDefault("Content-Type", "").Split(';', 2)[0].Trim().Equals("application/json", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Closed framing");
        var host = headers.GetValueOrDefault("Host", "");
        if (host != $"127.0.0.1:{Port}" && host != $"localhost:{Port}" && host != _permittedHost) throw new ArgumentException("Closed host");
        var body = new byte[length]; await stream.ReadExactlyAsync(body, ct);
        return new(first[1], body, headers);
    }
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel(); _listener.Stop();
        foreach (var entry in _connections.Values) entry.Client.Dispose();
        try { await _accept; } catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException) { }
        await Task.WhenAll(_connections.Values.Select(c => c.Work));
        // Continuations release their own slots. Semaphore is intentionally not disposed until all have completed.
        _stop.Dispose();
    }
}
