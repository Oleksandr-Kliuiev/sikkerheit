using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Authentication;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalPublicHttpsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }
    private sealed class StreamingContent(int bytes) : HttpContent
    {
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(new byte[bytes], Ct).AsTask();
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new MemoryStream(new byte[bytes]));
    }

    private static HttpResponseMessage Response(HttpStatusCode status = HttpStatusCode.OK, string type = "text/plain", int bytes = 1)
    {
        var response = new HttpResponseMessage(status) { Content = new ByteArrayContent(new byte[bytes]) };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(type); return response;
    }

    [Fact]
    public async Task Fixed_resolver_never_uses_system_dns_or_caller_credentials_and_sends_only_wire_bytes()
    {
        var query = ExternalDnsQuestion.Create("example.test", "TXT").Query();
        var client = new ExternalPublicHttps((_, _) => throw new InvalidOperationException("must not resolve"), (destination, pins) =>
        {
            Assert.Equal(new[] { "1.1.1.1", "1.0.0.1" }, pins.Select(p => p.ToString()));
            return new Handler(async (request, ct) =>
            {
                Assert.Equal(HttpMethod.Post, request.Method); Assert.Equal(HttpVersion.Version11, request.Version);
                Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
                Assert.Equal("cloudflare-dns.com", request.RequestUri!.Host); Assert.Equal("/dns-query", request.RequestUri.AbsolutePath);
                Assert.Null(request.Headers.Authorization); Assert.False(request.Headers.Contains("Cookie"));
                Assert.True(request.Headers.CacheControl!.NoCache);
                Assert.Equal(query, await request.Content!.ReadAsByteArrayAsync(ct));
                Assert.Equal("application/dns-message", request.Content.Headers.ContentType!.MediaType);
                return Response(type: "application/dns-message");
            });
        });
        await client.SendAsync(ExternalHttpsRequest.Dns(query), Ct);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("::ffff:10.0.0.1")]
    public async Task Private_or_mixed_resolution_is_blocked_before_http(string address)
    {
        var called = false;
        var client = new ExternalPublicHttps((_, _) => Task.FromResult<IReadOnlyList<IPAddress>>(
            [IPAddress.Parse("8.8.8.8"), IPAddress.Parse(address)]), (_, _) => { called = true; throw new InvalidOperationException(); });
        Assert.Equal("destination_outside_scope", (await Assert.ThrowsAsync<ExternalValidationException>(() =>
            client.SendAsync(ExternalHttpsRequest.Policy("example.test"), Ct))).Code);
        Assert.False(called);
    }

    [Theory]
    [InlineData(301, "text/plain", null)]
    [InlineData(302, "text/plain", null)]
    [InlineData(403, "text/plain", null)]
    [InlineData(500, "text/plain", null)]
    [InlineData(200, "text/html", null)]
    [InlineData(200, "text/plain", "gzip")]
    public async Task Redirects_authorization_errors_wrong_media_and_compression_are_not_policy_facts(int status, string type, string? coding)
    {
        var client = new ExternalPublicHttps((_, _) => Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Parse("8.8.8.8")]),
            (_, _) => new Handler((_, _) =>
            {
                var response = Response((HttpStatusCode)status, type);
                if (coding is not null) response.Content.Headers.ContentEncoding.Add(coding);
                response.Headers.Location = new Uri("http://169.254.169.254/secret");
                return Task.FromResult(response);
            }));
        Assert.Equal("network_error", (await Assert.ThrowsAsync<ExternalFetchException>(() =>
            client.SendAsync(ExternalHttpsRequest.Policy("example.test"), Ct))).Code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Response_limit_is_enforced_with_and_without_content_length(bool hideLength)
    {
        var client = new ExternalPublicHttps((_, _) => Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Parse("8.8.8.8")]),
            (_, _) => new Handler((_, _) =>
            {
                var response = Response(bytes: 65537);
                if (hideLength) response.Content = new StreamingContent(65537);
                response.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
                if (hideLength) Assert.Null(response.Content.Headers.ContentLength);
                return Task.FromResult(response);
            }));
        Assert.Equal("response_limit", (await Assert.ThrowsAsync<ExternalFetchException>(() =>
            client.SendAsync(ExternalHttpsRequest.Policy("example.test"), Ct))).Code);
    }

    [Fact]
    public async Task An_aged_doh_response_is_rejected_without_claiming_fresh_dns()
    {
        var client = new ExternalPublicHttps((_, _) => throw new InvalidOperationException(), (_, _) => new Handler((_, _) =>
        {
            var response = Response(type: "application/dns-message"); response.Headers.Age = TimeSpan.FromSeconds(30);
            return Task.FromResult(response);
        }));
        Assert.Equal("network_error", (await Assert.ThrowsAsync<ExternalFetchException>(() =>
            client.SendAsync(ExternalHttpsRequest.Dns(ExternalDnsQuestion.Create("example.test", "TXT").Query()), Ct))).Code);
    }

    [Fact]
    public async Task Cancellation_is_propagated_instead_of_becoming_a_dns_timeout_fact()
    {
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(Ct); await cancelled.CancelAsync();
        var client = new ExternalPublicHttps((_, _) => throw new InvalidOperationException(), (_, _) => new Handler(async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token); return Response();
        }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.SendAsync(
            ExternalHttpsRequest.Dns(ExternalDnsQuestion.Create("example.test", "TXT").Query()), cancelled.Token));
    }

    [Fact]
    public void Real_handler_disables_proxy_cookies_redirects_and_legacy_tls()
    {
        using var handler = ExternalPublicHttps.Handler("example.test", [IPAddress.Parse("8.8.8.8")]);
        Assert.False(handler.AllowAutoRedirect); Assert.False(handler.UseProxy); Assert.False(handler.UseCookies); Assert.Null(handler.Credentials);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, handler.SslOptions.EnabledSslProtocols);
        Assert.NotNull(handler.ConnectCallback); Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);
    }

    [Fact]
    public async Task Connected_address_is_checked_after_the_socket_connects()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        await Assert.ThrowsAsync<ExternalValidationException>(async () =>
        {
            await ExternalPublicHttps.ConnectAsync("example.test", [IPAddress.Parse("8.8.8.8")], new DnsEndPoint("example.test", 443), Ct,
                async (_, token) =>
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    await socket.ConnectAsync(endpoint, token); return socket;
                });
        });
    }

    [Theory]
    [InlineData("other.test", 443)]
    [InlineData("example.test", 80)]
    public async Task Destination_must_remain_the_authorized_host_and_port(string host, int port)
    {
        await Assert.ThrowsAsync<ExternalFetchException>(async () =>
            await ExternalPublicHttps.ConnectAsync("example.test", [IPAddress.Parse("8.8.8.8")], new DnsEndPoint(host, port), Ct,
                (_, _) => throw new InvalidOperationException("must not connect")));
    }
}
