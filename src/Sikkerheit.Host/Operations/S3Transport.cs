using System.Net;
using System.Xml;
using System.Xml.Linq;

namespace Sikkerheit.Host.Operations;

public sealed class S3LogOptions
{
    public string Endpoint { get; set; } = "";
    public string Region { get; set; } = "";
    public string Bucket { get; set; } = "";
    public string AccessKey { get; set; } = "";
    public string SecretKey { get; set; } = "";
    public string? SessionToken { get; set; }
    public DateTimeOffset? CredentialsExpireAt { get; set; }

    public void Validate()
    {
        if (!Uri.TryCreate(Endpoint, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.AbsolutePath != "/"
            || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0
            || !System.Text.RegularExpressions.Regex.IsMatch(Bucket, "^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
            || Bucket.Contains("..", StringComparison.Ordinal)
            || !System.Text.RegularExpressions.Regex.IsMatch(Region, "^[a-z0-9-]{1,63}$")
            || string.IsNullOrWhiteSpace(AccessKey) || string.IsNullOrWhiteSpace(SecretKey))
            throw new InvalidOperationException("SecurityLog:S3 requires an HTTPS root endpoint, region, bucket and credentials");
        if ((SessionToken is null) != (CredentialsExpireAt is null)
            || SessionToken is not null && (SessionToken.Length is 0 or > 16384 || SessionToken.Any(c => c < '!' || c > '~'))
            || AccessKey.StartsWith("ASIA", StringComparison.Ordinal) && SessionToken is null)
            throw new InvalidOperationException("Temporary S3 credentials require a session token and explicit expiry");
    }

    internal void CheckExpiry(DateTimeOffset now)
    {
        if (CredentialsExpireAt is { } expiry && expiry <= now)
            throw new SecurityLogUnavailableException("Temporary S3 credentials expired; refresh through the approved credential process");
    }
}

internal sealed class S3Transport(S3LogOptions options, HttpClient http, TimeProvider clock)
{
    internal async Task<HttpResponseMessage> SendAsync(HttpMethod method, string? key,
        Dictionary<string, string>? query, byte[]? body, Dictionary<string, string>? headers, CancellationToken ct)
    {
        options.CheckExpiry(clock.GetUtcNow());
        var path = "/" + S3Signing.Encode(options.Bucket) + (key is null ? "" : "/" + string.Join('/', key.Split('/').Select(S3Signing.Encode)));
        var suffix = query is null ? "" : "?" + S3Signing.Query(query);
        using var request = new HttpRequestMessage(method, options.Endpoint.TrimEnd('/') + path + suffix);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new("application/json");
        }
        if (headers is not null)
            foreach (var header in headers) request.Headers.TryAddWithoutValidation(header.Key, header.Value);
        S3Signing.Sign(request, body ?? [], options.AccessKey, options.SecretKey, options.Region, clock.GetUtcNow(), options.SessionToken);
        var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
        {
            var status = response.StatusCode;
            response.Dispose();
            throw new SecurityLogUnavailableException("S3 security log refused request: " + (int)status);
        }
        return response;
    }

    internal static string Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? values.Single() : "";

    internal static async Task<byte[]> BytesAsync(HttpResponseMessage response, int maximum, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int count;
        while ((count = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (output.Length + count > maximum) throw new SecurityLogUnavailableException("S3 response exceeds the permitted size");
            output.Write(buffer, 0, count);
        }
        return output.ToArray();
    }

    internal static async Task<XDocument> XmlAsync(HttpResponseMessage response, CancellationToken ct)
    {
        using var input = new MemoryStream(await BytesAsync(response, 4 * 1024 * 1024, ct));
        using var reader = XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        return XDocument.Load(reader);
    }

    internal static string Element(XContainer xml, string name) => xml.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value ?? "";
}
