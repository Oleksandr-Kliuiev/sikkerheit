using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Sikkerheit.Host.Operations;

// Read-only live protocol diagnostic: fixed EU bucket, no upload/delete/credential creation.
if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: B2MetadataProbe <private inventory credential file>");
    return 2;
}
try
{
    var file = new FileInfo(args[0]);
    if (!file.Exists || file.LinkTarget is not null || file.Length > 4096)
        throw new InvalidOperationException();
    if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(file.FullName)
        & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
           | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
        throw new InvalidOperationException();
    using var credential = JsonDocument.Parse(await File.ReadAllBytesAsync(file.FullName));
    var keyId = credential.RootElement.GetProperty("keyId").GetString() ?? throw new InvalidOperationException();
    var secret = credential.RootElement.GetProperty("applicationKey").GetString() ?? throw new InvalidOperationException();
    using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    const string endpoint = "https://s3.eu-central-003.backblazeb2.com";
    const string bucket = "sikkerheit-test-backup-20261018";
    const string region = "eu-central-003";
    var results = new Dictionary<string, object>();
    foreach (var operation in new[] { "object-lock", "versioning", "lifecycle", "acl" })
    {
        var query = S3Signing.Query(new Dictionary<string, string> { [operation] = "" });
        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint + "/" + S3Signing.Encode(bucket) + "?" + query);
        S3Signing.Sign(request, [], keyId, secret, region, DateTimeOffset.UtcNow);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        var entry = new Dictionary<string, object> { ["httpStatus"] = (int)response.StatusCode };
        if (response.IsSuccessStatusCode)
        {
            await using var stream = await response.Content.ReadAsStreamAsync();
            using var bytes = new MemoryStream();
            var block = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(block)) > 0)
            {
                if (bytes.Length + read > 65536) throw new InvalidOperationException();
                bytes.Write(block, 0, read);
            }
            bytes.Position = 0;
            using var reader = XmlReader.Create(bytes, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            var xml = XDocument.Load(reader);
            string Value(string name) => xml.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value ?? "";
            if (operation == "object-lock")
            {
                entry["enabled"] = Value("ObjectLockEnabled") == "Enabled";
                entry["defaultCompliance30Days"] = Value("Mode") == "COMPLIANCE" && Value("Days") == "30";
                entry["defaultRetentionPresent"] = xml.Descendants().Any(e => e.Name.LocalName == "DefaultRetention");
            }
            if (operation == "versioning") entry["enabled"] = Value("Status") == "Enabled";
            if (operation == "lifecycle") entry["ruleCount"] = xml.Descendants().Count(e => e.Name.LocalName == "Rule");
            if (operation == "acl")
                entry["publicGrant"] = xml.Descendants().Any(e => e.Name.LocalName == "URI"
                    && (e.Value.EndsWith("/AllUsers", StringComparison.Ordinal)
                        || e.Value.EndsWith("/AuthenticatedUsers", StringComparison.Ordinal)));
        }
        results[operation] = entry;
    }
    Console.WriteLine(JsonSerializer.Serialize(new { format = "sikkerheit-b2-s3-metadata-v1", at = DateTimeOffset.UtcNow,
        endpoint, bucket, productionSignerUsed = true, requests = results, writesPerformed = false,
        journalQualified = false, resticQualified = false, productionReady = false }));
    return 0;
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or HttpRequestException
    or TaskCanceledException or JsonException or XmlException or InvalidOperationException or KeyNotFoundException)
{
    Console.Error.WriteLine("B2 metadata probe failed; no credentials, signed requests or raw responses are logged.");
    return 1;
}
