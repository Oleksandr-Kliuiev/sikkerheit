using System.Globalization;
using System.Text.Json;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;

// Fixed approved synthetic bucket only. No credential discovery, IAM changes, uploads of user files, or deletes.
const string bucket = "sikkerheit-test-journal-20261018-926804199556";
var write = args.Length == 5 && args[2] == "--write-synthetic" && args[3] == "--receipt";
var restore = args.Length == 4 && args[2] == "--restore-synthetic";
if (args.Length == 1 && args[0] == "--plan")
{
    Console.WriteLine(JsonSerializer.Serialize(new { bucket, region = "eu-north-1", credentialType = "temporary-only",
        defaultMode = "read-only", optionalWriteFlag = "--write-synthetic --receipt <new private JSON>", maximumRecords = 1,
        createsAccess = false, changesBucketConfiguration = false, journalQualified = false }));
    return 0;
}
if ((args.Length != 2 && !write && !restore) || args[0] != "--credentials")
{
    Console.Error.WriteLine("Usage: AwsJournalProbe --plan | --credentials <private JSON> [--write-synthetic --receipt <new JSON> | --restore-synthetic <receipt JSON>]");
    return 2;
}
var phase = "private_credentials";
var steps = new List<string>();
try
{
    using var credentials = JsonDocument.Parse(ReadPrivate(args[1]));
    var json = credentials.RootElement;
    if (json.GetProperty("Version").GetInt32() != 1) throw new InvalidOperationException();
    var expiryText = json.GetProperty("Expiration").GetString()!;
    if (!System.Text.RegularExpressions.Regex.IsMatch(expiryText, @"(?:Z|[+-][0-9]{2}:[0-9]{2})$"))
        throw new InvalidOperationException();
    var expiration = DateTimeOffset.Parse(expiryText, CultureInfo.InvariantCulture);
    if (expiration <= DateTimeOffset.UtcNow.AddMinutes(5) || expiration > DateTimeOffset.UtcNow.AddHours(2))
        throw new InvalidOperationException();
    var options = new S3LogOptions { Endpoint = "https://s3.eu-north-1.amazonaws.com", Region = "eu-north-1", Bucket = bucket,
        AccessKey = json.GetProperty("AccessKeyId").GetString()!, SecretKey = json.GetProperty("SecretAccessKey").GetString()!,
        SessionToken = json.GetProperty("SessionToken").GetString()!, CredentialsExpireAt = expiration };
    options.Validate();
    using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    var log = new S3SecurityLog(options, http, TimeProvider.System);
    phase = "production_policy_check";
    await log.CheckPolicyAsync(timeout.Token);
    steps.Add(phase);
    if (write)
    {
        var now = DateTimeOffset.UtcNow;
        var organization = Guid.NewGuid();
        var record = new SecurityLogRecord(Guid.NewGuid(), "organization.disable", organization, "organization",
            organization.ToString(), now, "sikkerheit-synthetic-aws-probe", null);
        phase = "persist_synthetic_receipt_before_upload";
        SavePrivate(args[4], JsonSerializer.SerializeToUtf8Bytes(new { bucket, record }));
        phase = "production_append_and_head";
        await log.AppendAsync(record, timeout.Token);
        steps.Add(phase);
        phase = "production_replay";
        var found = false;
        await foreach (var replayed in log.ReadSinceAsync(now.AddSeconds(-1), timeout.Token))
            if (replayed == record) found = true;
        if (!found) throw new InvalidOperationException();
        steps.Add(phase);
        phase = "duplicate_conditional_write";
        var rejected = false;
        try { await log.AppendAsync(record, timeout.Token); }
        catch (SecurityLogUnavailableException error) when (error.Message == "S3 security log refused request: 412")
        { rejected = true; }
        if (!rejected) throw new InvalidOperationException();
        steps.Add(phase);
    }
    if (restore)
    {
        phase = "read_synthetic_receipt";
        using var receipt = JsonDocument.Parse(ReadPrivate(args[3]));
        if (receipt.RootElement.GetProperty("bucket").GetString() != bucket) throw new InvalidOperationException();
        var expected = receipt.RootElement.GetProperty("record").Deserialize<SecurityLogRecord>()!;
        if (expected.CorrelationId != "sikkerheit-synthetic-aws-probe") throw new InvalidOperationException();
        phase = "independent_production_replay";
        SecurityLogRecord? recovered = null;
        await foreach (var record in log.ReadSinceAsync(expected.OccurredAt.AddSeconds(-1), timeout.Token))
            if (record == expected) recovered = record;
        if (recovered is null) throw new InvalidOperationException();
        SavePrivate(args[3] + ".restored.json", JsonSerializer.SerializeToUtf8Bytes(new { bucket, record = recovered }));
        steps.Add(phase);
    }
    Console.WriteLine(JsonSerializer.Serialize(new { format = "sikkerheit-aws-journal-probe-v1", phase = "complete", steps,
        metadataPassed = true, syntheticRoundtripPassed = write, duplicateRejected = write, independentReplayPassed = restore, credentialType = "temporary",
        productionDataUsed = false, createsAccess = false, journalQualified = false,
        pending = new[] { "independent_runtime_and_recovery_iam_denial", "negative_policy_conditions", "operational_monitoring" } }));
    return 0;
}

catch (Exception)
{
    // Provider bodies, exception messages, signed headers, credential paths and values never cross this boundary.
    Console.Error.WriteLine(JsonSerializer.Serialize(new { format = "sikkerheit-aws-journal-probe-v1", phase, steps,
        failed = true, journalQualified = false, automaticRetryAllowed = false }));
    return 1;
}

static void SavePrivate(string name, byte[] content)
{
    var path = Path.GetFullPath(name);
    for (var directory = new FileInfo(path).Directory; directory is not null; directory = directory.Parent)
        if (directory.LinkTarget is not null) throw new InvalidOperationException();
    var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
    if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    using var stream = new FileStream(path, options);
    stream.Write(content);
}

static string ReadPrivate(string name)
{
    var file = new FileInfo(Path.GetFullPath(name));
    if (!file.Exists || file.LinkTarget is not null || file.Length > 65536)
        throw new InvalidOperationException();
    for (var directory = file.Directory; directory is not null; directory = directory.Parent)
        if (directory.LinkTarget is not null) throw new InvalidOperationException();
    return PrivateMaterial.ReadText(file.FullName);
}
