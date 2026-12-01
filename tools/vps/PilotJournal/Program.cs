using System.Globalization;
using System.Text.Json;
using Sikkerheit.Host.Operations;

const string bucket = "sikkerheit-company-pilot-journal-20261022-926804199556";
if (args.Length != 3 || args[0] is not ("check" or "append" or "replay"))
{
    Console.Error.WriteLine("Usage: PilotJournal check|append|replay <private credential> <new receipt or existing receipt>");
    return 2;
}
var phase = "private_material";
try
{
    var credentialPath = Path.GetFullPath(args[1]);
    var info = new FileInfo(credentialPath);
    if (info.LinkTarget is not null || info.Length > 16384 || !OperatingSystem.IsWindows() &&
        (File.GetUnixFileMode(credentialPath) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
         UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
        throw new InvalidOperationException("Private credential required");
    using var credentials = JsonDocument.Parse(File.ReadAllBytes(credentialPath));
    var root = credentials.RootElement;
    if (DateTimeOffset.Parse(root.GetProperty("policyExpiresAt").GetString()!, CultureInfo.InvariantCulture) <= DateTimeOffset.UtcNow)
        throw new InvalidOperationException("Policy deadline passed");
    var options = new S3LogOptions { Endpoint = "https://s3.eu-north-1.amazonaws.com", Region = "eu-north-1", Bucket = bucket,
        AccessKey = root.GetProperty("AccessKeyId").GetString()!, SecretKey = root.GetProperty("SecretAccessKey").GetString()! };
    using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    var log = new S3SecurityLog(options, http, TimeProvider.System);
    phase = "production_policy_read";
    await log.CheckPolicyAsync(timeout.Token);
    if (args[0] == "check")
    {
        Console.WriteLine(JsonSerializer.Serialize(new { bucket, policyReadPassed = true, cloudWrites = false }));
        return 0;
    }
    SecurityLogRecord record;
    if (args[0] == "append")
    {
        var organization = Guid.NewGuid();
        record = new(Guid.NewGuid(), "organization.disable", organization, "organization", organization.ToString(),
            DateTimeOffset.UtcNow, "sikkerheit-company-pilot-storage-qualification", null);
        phase = "save_receipt_before_append";
        SavePrivate(args[2], JsonSerializer.SerializeToUtf8Bytes(new { bucket, record }));
        phase = "production_append_head";
        await log.AppendAsync(record, timeout.Token);
        phase = "conditional_duplicate";
        var rejected = false;
        try { await log.AppendAsync(record, timeout.Token); }
        catch (SecurityLogUnavailableException error) when (error.Message == "S3 security log refused request: 412")
        { rejected = true; }
        if (!rejected) throw new InvalidOperationException("Duplicate was not rejected");
    }
    else
    {
        using var receipt = JsonDocument.Parse(File.ReadAllBytes(args[2]));
        if (receipt.RootElement.GetProperty("bucket").GetString() != bucket) throw new InvalidOperationException();
        record = receipt.RootElement.GetProperty("record").Deserialize<SecurityLogRecord>()!;
        if (record.CorrelationId != "sikkerheit-company-pilot-storage-qualification") throw new InvalidOperationException();
    }
    phase = "production_version_aware_replay";
    var found = false;
    await foreach (var item in log.ReadSinceAsync(record.OccurredAt.AddSeconds(-1), timeout.Token))
        if (item == record) found = true;
    if (!found) throw new InvalidOperationException("Replay did not find the receipt");
    SavePrivate(args[2] + (args[0] == "append" ? ".writer-result.json" : ".recovery-result.json"),
        JsonSerializer.SerializeToUtf8Bytes(new { bucket, recordId = record.Id, replayPassed = true,
            appendPassed = args[0] == "append", independentRecoveryCredential = args[0] == "replay",
            companyDataUsed = false, qualifiedForRealDatabaseRestore = false }));
    Console.WriteLine(JsonSerializer.Serialize(new { bucket, mode = args[0], appendPassed = args[0] == "append",
        replayPassed = true, duplicateRejected = args[0] == "append", companyDataUsed = false }));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(JsonSerializer.Serialize(new { stopped = true, phase, errorType = error.GetType().Name }));
    return 1;
}

static void SavePrivate(string path, byte[] bytes)
{
    var absolute = Path.GetFullPath(path);
    if (new FileInfo(absolute).LinkTarget is not null) throw new InvalidOperationException();
    var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
    if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    using var output = new FileStream(absolute, options);
    output.Write(bytes);
    output.Flush(flushToDisk: true);
}
