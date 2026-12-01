using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.M365;

public sealed record DefenderTokens(IGraphTokenProvider Provider)
{
    public static DefenderTokens Create(M365Options options, TimeProvider clock)
    {
        if (string.IsNullOrEmpty(options.ClientId)) return new(new UnconfiguredGraphTokenProvider());
        IClientAssertion assertion;
        if (!string.IsNullOrEmpty(options.CertificateFile) && !string.IsNullOrEmpty(options.CertificatePasswordFile))
            assertion = new FileClientAssertion(options.ClientId, options.CertificateFile, options.CertificatePasswordFile, clock);
        else if (!string.IsNullOrEmpty(options.KeyVaultUri) && !string.IsNullOrEmpty(options.CertificateName))
            assertion = new KeyVaultClientAssertion(options.ClientId, new Uri(options.KeyVaultUri), options.CertificateName, clock);
        else return new(new UnconfiguredGraphTokenProvider());
        return new(new AssertionGraphTokenProvider(options.ClientId, assertion, "https://api.securitycenter.microsoft.com"));
    }
}

/// <summary>Read-only MDE client with a separate token audience, bounded pages and same-host continuation.</summary>
public sealed class DefenderEndpointClient(HttpClient http, DefenderTokens tokens, GraphLimiter limiter, TimeProvider clock)
{
    public const string Host = "api.security.microsoft.com";

    public async Task<GraphPages> MachinesAsync(Guid tenant, CancellationToken ct)
    {
        var items = new List<JsonElement>();
        var url = new Uri($"https://{Host}/api/machines?$top=500");
        for (var page = 0; page < 10; page++)
        {
            var body = await ReadAsync(tenant, url, ct);
            if (!body.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.Array)
                return new(items, false);
            foreach (var item in value.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || items.Count >= 2000) return new(items, false);
                items.Add(item.Clone());
            }
            if (!body.TryGetProperty("@odata.nextLink", out var next)) return new(items, true);
            if (next.ValueKind != JsonValueKind.String || !Uri.TryCreate(next.GetString(), UriKind.Absolute, out var continuation)
                || continuation.Scheme != "https" || continuation.Host != Host || !continuation.IsDefaultPort
                || continuation.UserInfo.Length != 0 || continuation.AbsolutePath != "/api/machines" || continuation.Fragment.Length != 0)
                return new(items, false);
            url = continuation;
        }
        return new(items, false);
    }

    private async Task<JsonElement> ReadAsync(Guid tenant, Uri url, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            await limiter.WaitAsync(GraphLimit.DefenderEndpoint, tenant, 1, ct);
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.Provider.GetTokenAsync(tenant, ct));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                var delay = response.Headers.RetryAfter?.Delta
                    ?? (response.Headers.RetryAfter?.Date is { } date ? date - clock.GetUtcNow() : TimeSpan.FromSeconds(60));
                await limiter.DeferAsync(GraphLimit.DefenderEndpoint, tenant, delay > TimeSpan.Zero ? delay : TimeSpan.FromSeconds(1), ct);
                if (attempt < 3) continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new GraphException(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
                    ? GraphFailure.Forbidden : response.StatusCode == HttpStatusCode.NotFound ? GraphFailure.NotFound : GraphFailure.Temporary,
                    (int)response.StatusCode, null, "Defender endpoint request failed");
            await using var input = await response.Content.ReadAsStreamAsync(ct);
            using var data = new MemoryStream();
            var buffer = new byte[65536];
            int count;
            while ((count = await input.ReadAsync(buffer, ct)) > 0)
            {
                if (data.Length + count > 4 * 1024 * 1024) throw new GraphException(GraphFailure.Temporary, 200, null, "Defender response too large");
                data.Write(buffer, 0, count);
            }
            using var document = JsonDocument.Parse(data.ToArray());
            return document.RootElement.Clone();
        }
    }
}
