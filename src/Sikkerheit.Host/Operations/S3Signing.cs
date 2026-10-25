using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Sikkerheit.Host.Operations;

/// <summary>Restricted S3 Signature V4: HTTPS, path-style, signed payloads, no redirects or presigned links.</summary>
internal static class S3Signing
{
    internal static string Encode(string value) => Uri.EscapeDataString(value);
    internal static string Query(IEnumerable<KeyValuePair<string, string>> values) => string.Join('&',
        values.Select(p => (Key: Encode(p.Key), Value: Encode(p.Value))).OrderBy(p => p.Key, StringComparer.Ordinal)
            .ThenBy(p => p.Value, StringComparer.Ordinal).Select(p => p.Key + "=" + p.Value));

    internal static void Sign(HttpRequestMessage request, byte[] body, string accessKey, string secretKey,
        string region, DateTimeOffset now, string? sessionToken = null)
    {
        if (sessionToken is not null)
        {
            if (sessionToken.Length is 0 or > 16384 || sessionToken.Any(c => c < '!' || c > '~')
                || request.Headers.Contains("x-amz-security-token"))
                throw new InvalidOperationException("Invalid or duplicate S3 session token");
            request.Headers.Add("x-amz-security-token", sessionToken);
        }
        var uri = request.RequestUri!;
        var date = now.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var timestamp = now.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var hash = Hex(SHA256.HashData(body));
        request.Headers.Host = uri.Authority;
        request.Headers.TryAddWithoutValidation("x-amz-date", timestamp);
        request.Headers.TryAddWithoutValidation("x-amz-content-sha256", hash);
        var headers = request.Headers.Where(p => p.Key != "Authorization")
            .Select(p => (Name: p.Key.ToLowerInvariant(), Value: string.Join(',', p.Value).Trim()))
            .OrderBy(p => p.Name, StringComparer.Ordinal).ToArray();
        var names = string.Join(';', headers.Select(p => p.Name));
        var canonical = request.Method.Method + "\n" + uri.AbsolutePath + "\n" + uri.Query.TrimStart('?') + "\n"
            + string.Concat(headers.Select(p => p.Name + ":" + p.Value + "\n")) + "\n" + names + "\n" + hash;
        var scope = date + "/" + region + "/s3/aws4_request";
        var toSign = "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + Hex(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
        var dateKey = Mac(Encoding.UTF8.GetBytes("AWS4" + secretKey), date);
        var regionKey = Mac(dateKey, region);
        var serviceKey = Mac(regionKey, "s3");
        var signingKey = Mac(serviceKey, "aws4_request");
        request.Headers.TryAddWithoutValidation("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
            + ", SignedHeaders=" + names + ", Signature=" + Hex(Mac(signingKey, toSign)));
        foreach (var key in new[] { dateKey, regionKey, serviceKey, signingKey }) CryptographicOperations.ZeroMemory(key);
    }

    private static byte[] Mac(byte[] key, string text) => HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
    private static string Hex(byte[] value) => Convert.ToHexStringLower(value);
}
