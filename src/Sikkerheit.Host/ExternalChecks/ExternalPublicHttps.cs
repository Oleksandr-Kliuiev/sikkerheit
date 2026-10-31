using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Sikkerheit.Host.ExternalChecks;

public sealed class ExternalFetchException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

/// <summary>Only two typed destinations: the fixed resolver, or one canonical MTA-STS policy resource.</summary>
public sealed class ExternalHttpsRequest
{
    public Uri Uri { get; }
    public ReadOnlyMemory<byte> Body { get; }
    public bool IsDns { get; }
    public int MaximumBytes => IsDns ? 65535 : 65536;
    public string MediaType => IsDns ? "application/dns-message" : "text/plain";
    private ExternalHttpsRequest(Uri uri, ReadOnlyMemory<byte> body, bool dns) { Uri = uri; Body = body; IsDns = dns; }
    public static ExternalHttpsRequest Dns(ReadOnlyMemory<byte> query)
    {
        if (query.Length is < 17 or > 512) throw new ExternalFetchException("invalid_request");
        return new(new Uri("https://cloudflare-dns.com/dns-query"), query.ToArray(), true);
    }
    public static ExternalHttpsRequest Policy(string domain)
    {
        var canonical = ExternalTarget.Create("domain", domain, null, null);
        if (canonical.Host != domain) throw new ExternalFetchException("invalid_request");
        var host = ExternalTarget.Create("domain", "mta-sts." + domain, null, null).Host;
        return new(new Uri("https://" + host + "/.well-known/mta-sts.txt"), ReadOnlyMemory<byte>.Empty, false);
    }
}

public sealed record ExternalHttpsResponse(HttpStatusCode Status, byte[] Body);
public interface IExternalPublicHttps
{
    Task<ExternalHttpsResponse> SendAsync(ExternalHttpsRequest request, CancellationToken ct);
}

/// <summary>Single-use HTTP/1.1 + TLS, no cookies/auth/proxy/redirect, fixed connection addresses and bounded bodies.</summary>
public sealed class ExternalPublicHttps : IExternalPublicHttps
{
    private readonly Func<string, CancellationToken, Task<IReadOnlyList<IPAddress>>> resolve;
    private readonly Func<ExternalHttpsRequest, IReadOnlyList<IPAddress>, HttpMessageHandler> handler;
    private static readonly IPAddress[] ResolverAddresses = [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("1.0.0.1")];

    public ExternalPublicHttps() : this(async (host, ct) => await Dns.GetHostAddressesAsync(host, ct),
        (request, pins) => Handler(request.Uri.IdnHost, pins)) { }
    internal ExternalPublicHttps(Func<string, CancellationToken, Task<IReadOnlyList<IPAddress>>> resolve,
        Func<ExternalHttpsRequest, IReadOnlyList<IPAddress>, HttpMessageHandler> handler)
    { this.resolve = resolve; this.handler = handler; }

    public async Task<ExternalHttpsResponse> SendAsync(ExternalHttpsRequest request, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(request.IsDns ? 3 : 5));
        try
        {
            var pins = ExternalNetwork.PinPublicAddresses(request.IsDns ? ResolverAddresses : await resolve(request.Uri.IdnHost, deadline.Token));
            using var client = new HttpClient(handler(request, pins)) { Timeout = Timeout.InfiniteTimeSpan };
            using var message = new HttpRequestMessage(request.IsDns ? HttpMethod.Post : HttpMethod.Get, request.Uri)
            { Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(request.MediaType));
            message.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, MaxAge = TimeSpan.Zero };
            message.Headers.UserAgent.ParseAdd("Sikkerheit-external/1");
            message.Headers.ConnectionClose = true;
            if (request.IsDns)
            {
                message.Content = new ByteArrayContent(request.Body.ToArray());
                message.Content.Headers.ContentType = new MediaTypeHeaderValue(request.MediaType);
            }
            using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!request.IsDns && response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
                return new(response.StatusCode, []);
            if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentEncoding.Any(c => c != "identity")
                || request.IsDns && response.Headers.Age is { } age && age > TimeSpan.Zero
                || !string.Equals(response.Content.Headers.ContentType?.MediaType, request.MediaType, StringComparison.OrdinalIgnoreCase))
                throw new ExternalFetchException("network_error");
            if (response.Content.Headers.ContentLength > request.MaximumBytes) throw new ExternalFetchException("response_limit");
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var bytes = new MemoryStream(); var chunk = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(chunk, deadline.Token)) > 0)
            {
                if (bytes.Length + read > request.MaximumBytes) throw new ExternalFetchException("response_limit");
                bytes.Write(chunk, 0, read);
            }
            return new(response.StatusCode, bytes.ToArray());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new ExternalFetchException("timeout"); }
        catch (HttpRequestException) { throw new ExternalFetchException("network_error"); }
        catch (SocketException) { throw new ExternalFetchException("network_error"); }
        catch (IOException) { throw new ExternalFetchException("network_error"); }
    }

    internal static SocketsHttpHandler Handler(string host, IReadOnlyList<IPAddress> pins) => new()
    {
        UseProxy = false, UseCookies = false, Credentials = null, AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None, MaxResponseHeadersLength = 16, MaxConnectionsPerServer = 1,
        ConnectTimeout = TimeSpan.FromSeconds(2), PooledConnectionLifetime = TimeSpan.Zero,
        SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        ConnectCallback = (context, ct) => ConnectAsync(host, pins, context.DnsEndPoint, ct),
    };

    internal static async ValueTask<Stream> ConnectAsync(string host, IReadOnlyList<IPAddress> pins, DnsEndPoint destination,
        CancellationToken ct, Func<IPAddress, CancellationToken, Task<Socket>>? connector = null)
    {
        if (destination.Host != host || destination.Port != 443) throw new ExternalFetchException("destination_outside_scope");
        ExternalNetwork.PinPublicAddresses(pins);
        foreach (var address in pins)
        {
            Socket? socket = null;
            try
            {
                if (connector is not null) socket = await connector(address, ct);
                else
                {
                    socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    await socket.ConnectAsync(new IPEndPoint(address, 443), ct);
                }
                if (socket.RemoteEndPoint is not IPEndPoint connected) throw new ExternalFetchException("destination_outside_scope");
                ExternalNetwork.RequirePinnedAddress(connected.Address, pins);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException) { socket?.Dispose(); }
            catch { socket?.Dispose(); throw; }
        }
        throw new ExternalFetchException("network_error");
    }
}
