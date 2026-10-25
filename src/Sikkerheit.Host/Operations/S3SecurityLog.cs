using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Sikkerheit.Host.Operations;

/// <summary>Production VPS journal: independently administered S3 Object Lock COMPLIANCE, versioned objects.</summary>
public sealed class S3SecurityLog : ISecurityLog
{
    private readonly S3Transport _s3;
    private readonly TimeProvider _clock;

    public S3SecurityLog(S3LogOptions options, HttpClient http, TimeProvider clock)
    {
        options.Validate();
        _s3 = new(options, http, clock);
        _clock = clock;
    }

    public async Task CheckPolicyAsync(CancellationToken ct)
    {
        using var response = await _s3.SendAsync(HttpMethod.Get, null, new() { ["object-lock"] = "" }, null, null, ct);
        var policy = await S3Transport.XmlAsync(response, ct);
        if (S3Transport.Element(policy, "ObjectLockEnabled") != "Enabled" || S3Transport.Element(policy, "Mode") != "COMPLIANCE"
            || !int.TryParse(S3Transport.Element(policy, "Days"), out var days) || days is < 30 or > 31)
            throw new SecurityLogUnavailableException("S3 journal needs default Object Lock COMPLIANCE for 30 days (at most 31)");
        using var version = await _s3.SendAsync(HttpMethod.Get, null, new() { ["versioning"] = "" }, null, null, ct);
        if (S3Transport.Element(await S3Transport.XmlAsync(version, ct), "Status") != "Enabled")
            throw new SecurityLogUnavailableException("S3 journal versioning must be Enabled");
        using var lifecycle = await _s3.SendAsync(HttpMethod.Get, null, new() { ["lifecycle"] = "" }, null, null, ct);
        var rules = (await S3Transport.XmlAsync(lifecycle, ct)).Descendants().Where(e => e.Name.LocalName == "Rule"
            && S3Transport.Element(e, "Status") == "Enabled").ToArray();
        var expiry = rules.Length == 1 ? rules[0] : null;
        if (expiry is null || S3Transport.Element(expiry, "ID") != "sikkerheit-journal-expiry"
            || S3Transport.Element(expiry, "Prefix") != "" || expiry.Descendants().Any(e => e.Name.LocalName == "Tag")
            || S3Transport.Element(expiry, "Days") != "45" || S3Transport.Element(expiry, "NoncurrentDays") != "1")
            throw new SecurityLogUnavailableException("S3 journal needs the dedicated 45-day lifecycle with noncurrent expiry after one day");
        using var acl = await _s3.SendAsync(HttpMethod.Get, null, new() { ["acl"] = "" }, null, null, ct);
        if ((await S3Transport.XmlAsync(acl, ct)).Descendants().Any(e => e.Name.LocalName == "URI"
            && (e.Value.EndsWith("/AllUsers", StringComparison.Ordinal) || e.Value.EndsWith("/AuthenticatedUsers", StringComparison.Ordinal))))
            throw new SecurityLogUnavailableException("S3 journal bucket must not grant public access");
    }

    public async Task AppendAsync(SecurityLogRecord record, CancellationToken ct)
    {
        try
        {
            await CheckPolicyAsync(ct);
            var content = JsonSerializer.SerializeToUtf8Bytes(record, Platform.ApiJson.Options);
            var digest = SHA256.HashData(content);
            // S3 normalizes retention timestamps to seconds/milliseconds. Do not compare sub-millisecond .NET ticks
            // against a normalized HEAD response; the one-minute margin still guarantees at least 30 full days.
            var retention = DateTimeOffset.FromUnixTimeSeconds(_clock.GetUtcNow().AddDays(30).AddMinutes(1).ToUnixTimeSeconds());
            using var response = await _s3.SendAsync(HttpMethod.Put, BlobSecurityLog.Name(record), null, content, new()
            {
                ["If-None-Match"] = "*", ["x-amz-object-lock-mode"] = "COMPLIANCE",
                ["x-amz-object-lock-retain-until-date"] = retention.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                ["x-amz-sdk-checksum-algorithm"] = "SHA256", ["x-amz-checksum-sha256"] = Convert.ToBase64String(digest),
                ["x-amz-meta-sikkerheit-sha256"] = Convert.ToHexStringLower(digest),
                ["x-amz-server-side-encryption"] = "AES256",
            }, ct);
            var version = Version(response);
            using var stored = await _s3.SendAsync(HttpMethod.Head, BlobSecurityLog.Name(record), new() { ["versionId"] = version }, null, null, ct);
            Verify(stored, version, digest, retention);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or System.Xml.XmlException
                                     or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new SecurityLogUnavailableException("S3 journal write or verification failed", error);
        }
    }

    public async IAsyncEnumerable<SecurityLogRecord> ReadSinceAsync(DateTimeOffset since,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        // Version listing, not current-object listing: delete markers must never hide a retained record from replay.
        var query = new Dictionary<string, string> { ["versions"] = "", ["prefix"] = "" };
        var names = new HashSet<string>(StringComparer.Ordinal);
        var from = since.UtcDateTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'", CultureInfo.InvariantCulture);
        while (true)
        {
            using var page = await _s3.SendAsync(HttpMethod.Get, null, query, null, null, ct);
            var xml = await S3Transport.XmlAsync(page, ct);
            foreach (var item in xml.Descendants().Where(e => e.Name.LocalName == "Version"))
            {
                var key = S3Transport.Element(item, "Key");
                if (string.CompareOrdinal(key, from) < 0) continue;
                if (!System.Text.RegularExpressions.Regex.IsMatch(key, @"^\d{8}T\d{13}Z-[0-9a-f]{32}\.json$") || !names.Add(key))
                    throw new SecurityLogUnavailableException("Unexpected or duplicate journal object version");
                var version = S3Transport.Element(item, "VersionId");
                using var response = await _s3.SendAsync(HttpMethod.Get, key, new() { ["versionId"] = version }, null, null, ct);
                var bytes = await S3Transport.BytesAsync(response, 64 * 1024, ct);
                Verify(response, version, SHA256.HashData(bytes), null);
                var record = JsonSerializer.Deserialize<SecurityLogRecord>(bytes, Platform.ApiJson.Options)
                    ?? throw new SecurityLogUnavailableException("Invalid journal object");
                if (BlobSecurityLog.Name(record) != key) throw new SecurityLogUnavailableException("Journal name does not match its record");
                Verify(response, version, SHA256.HashData(bytes), record.OccurredAt.AddDays(30));
                if (record.OccurredAt >= since) yield return record;
            }
            if (S3Transport.Element(xml, "IsTruncated") != "true") break;
            var next = S3Transport.Element(xml, "NextKeyMarker");
            var versionMarker = S3Transport.Element(xml, "NextVersionIdMarker");
            if (next.Length == 0 || (query.TryGetValue("key-marker", out var old) && old == next && query["version-id-marker"] == versionMarker))
                throw new SecurityLogUnavailableException("Invalid S3 version pagination");
            query["key-marker"] = next;
            query["version-id-marker"] = versionMarker;
        }
    }

    private static string Version(HttpResponseMessage response)
    {
        var version = S3Transport.Header(response, "x-amz-version-id");
        return version.Length > 0 && version != "null" ? version : throw new SecurityLogUnavailableException("S3 object is not versioned");
    }

    private static void Verify(HttpResponseMessage response, string version, byte[] digest, DateTimeOffset? minimum)
    {
        if (Version(response) != version || S3Transport.Header(response, "x-amz-object-lock-mode") != "COMPLIANCE"
            || S3Transport.Header(response, "x-amz-server-side-encryption") != "AES256"
            || S3Transport.Header(response, "x-amz-meta-sikkerheit-sha256") != Convert.ToHexStringLower(digest)
            || !DateTimeOffset.TryParse(S3Transport.Header(response, "x-amz-object-lock-retain-until-date"), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var retention) || (minimum is { } until && (retention < until || retention > until.AddDays(1))))
            throw new SecurityLogUnavailableException("S3 journal retention, version or checksum verification failed");
    }
}
