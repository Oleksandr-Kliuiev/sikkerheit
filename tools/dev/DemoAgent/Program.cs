// Local demo agent for development only: registers one synthetic device in a local Development service and sends one
// full scan built from a schema-valid batch file (contract examples or tools/windows-lab/synthetic). It never reads the
// machine it runs on and refuses any address other than http://localhost or http://127.0.0.1.
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

var options = Options.Parse(args);
using var http = new HttpClient { BaseAddress = options.Api, Timeout = TimeSpan.FromSeconds(20) };
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var installation = Guid.NewGuid();
var fingerprint = Convert.ToHexStringLower(SHA256.HashData(installation.ToByteArray()));
var template = JsonNode.Parse(File.ReadAllText(options.Batch))!.AsObject();
var supported = template["observations"]!.AsArray().Select(o => o!["checkId"]!.GetValue<string>()).Distinct().ToArray();

var nonce = (await Post("/api/v1/agent/challenges", new JsonObject { ["purpose"] = "enroll" }, 201))["nonce"]!.GetValue<string>();
var point = key.ExportParameters(false).Q;
var x = B64(point.X!);
var y = B64(point.Y!);
var thumbprint = B64(SHA256.HashData(Encoding.UTF8.GetBytes($$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
var request = Guid.NewGuid();
var prefix = options.Platform switch
{
    "windows" => "sikkerheit-enroll-v1", "macos" => "sikkerheit-macos-enroll-v1", _ => "sikkerheit-linux-enroll-v1",
};
var enrollment = new JsonObject
{
    ["registrationRequestId"] = request.ToString("D"), ["installationId"] = installation.ToString("D"),
    ["displayName"] = options.Name, ["machineFingerprint"] = fingerprint,
    ["publicKey"] = new JsonObject { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = x, ["y"] = y },
    ["keyProtection"] = "software", ["nonce"] = nonce,
    ["signature"] = Sign(string.Join('\n', prefix, nonce, request.ToString("D"), installation.ToString("D"), fingerprint,
        "software", thumbprint)),
};
if (options.Platform != "windows")
{
    enrollment["platform"] = options.Platform;
}
var device = (await Post("/api/v1/agent/enrollments", enrollment, 201, "Enrollment " + options.Key))["deviceId"]!.GetValue<string>();
nonce = (await Post("/api/v1/agent/challenges", new JsonObject { ["purpose"] = "session", ["deviceId"] = device }, 201))["nonce"]!
    .GetValue<string>();
var token = (await Post("/api/v1/agent/sessions", new JsonObject
{
    ["deviceId"] = device, ["nonce"] = nonce, ["signature"] = Sign(string.Join('\n', "sikkerheit-session-v1", nonce, device)),
}, 201))["accessToken"]!.GetValue<string>();
var bearer = "Bearer " + token;
var now = DateTimeOffset.UtcNow;
var configuration = await Post("/api/v1/agent/check-ins", new JsonObject
{
    ["observedAt"] = Time(now), ["agentVersion"] = "0.3.13", ["configSchemaVersion"] = 2,
    ["supportedCheckIds"] = new JsonArray(supported.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
    ["machineFingerprint"] = fingerprint, ["reportedDisplayName"] = options.Name, ["queueDepth"] = 0, ["bufferBytes"] = 0,
    ["droppedBatchCount"] = 0, ["rejectedBatchCount"] = 0, ["configRejected"] = false, ["serviceStarts"] = 1,
    ["lastCrashAt"] = null, ["workingSetMb"] = 40, ["cpuSeconds"] = 2, ["abandonedCollectors"] = 0,
}, 200, bearer);
var active = configuration["activeCheckIds"]!.AsArray().Select(v => v!.GetValue<string>()).ToHashSet(StringComparer.Ordinal);

// The scan happened `--hours-ago` hours ago and is delivered now, like a buffered batch after an offline period.
var completed = now.AddHours(-options.HoursAgo).AddSeconds(-30);
var batch = template.DeepClone().AsObject();
batch["scanId"] = Guid.NewGuid().ToString("D");
batch["sequence"] = configuration["lastAcceptedSequence"]!.GetValue<long>() + 1;
batch["policyVersion"] = configuration["policyVersion"]!.GetValue<int>();
batch["machineFingerprint"] = fingerprint;
batch["agentVersion"] = "0.3.13";
batch["startedAt"] = Time(completed.AddSeconds(-60));
batch["completedAt"] = Time(completed);
batch.Remove("scanRequestId");
var observations = new JsonArray();
foreach (var row in template["observations"]!.AsArray().Where(o => active.Contains(o!["checkId"]!.GetValue<string>())))
{
    var copy = row!.DeepClone().AsObject();
    copy["observedAt"] = Time(completed.AddSeconds(-10));
    observations.Add(copy);
}
batch["observations"] = observations;
var bytes = Encoding.UTF8.GetBytes(batch.ToJsonString());
var receipt = await PostBytes("/api/v1/agent/scans", bytes, 200, bearer, batch["scanId"]!.GetValue<string>(), Time(now));
Console.WriteLine(new JsonObject
{
    ["deviceId"] = device, ["name"] = options.Name, ["platform"] = options.Platform, ["observations"] = observations.Count,
    ["completedAt"] = Time(completed), ["accepted"] = receipt["acceptedAt"]?.DeepClone(),
}.ToJsonString());
return 0;

string Sign(string text) => B64(key.SignData(Encoding.UTF8.GetBytes(text), HashAlgorithmName.SHA256,
    DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

async Task<JsonObject> Post(string path, JsonObject body, int expected, string? authorization = null) =>
    await PostBytes(path, Encoding.UTF8.GetBytes(body.ToJsonString()), expected, authorization);

async Task<JsonObject> PostBytes(string path, byte[] body, int expected, string? authorization = null, string? scan = null,
    string? sentAt = null)
{
    using var message = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(body) };
    message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
    if (authorization is not null)
    {
        message.Headers.TryAddWithoutValidation("Authorization", authorization);
    }
    if (scan is not null)
    {
        message.Headers.Add("Idempotency-Key", scan);
        message.Headers.Add("Sikkerheit-Sent-At", sentAt!);
    }
    using var response = await http.SendAsync(message);
    var text = await response.Content.ReadAsStringAsync();
    if ((int)response.StatusCode != expected)
    {
        throw new InvalidOperationException($"{path} answered {(int)response.StatusCode}: {text}");
    }
    return JsonNode.Parse(text)!.AsObject();
}

static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static string Time(DateTimeOffset value) =>
    value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

internal sealed record Options(Uri Api, string Key, string Name, string Platform, string Batch, double HoursAgo)
{
    public static Options Parse(string[] args)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i + 1 < args.Length; i += 2)
        {
            values[args[i]] = args[i + 1];
        }
        var api = new Uri(values.GetValueOrDefault("--api", "http://localhost:5080"));
        if (api.Scheme != "http" || api.Host is not ("localhost" or "127.0.0.1"))
        {
            throw new ArgumentException("Only a local Development service may be used");
        }
        var platform = values.GetValueOrDefault("--platform", "windows");
        if (platform is not ("windows" or "macos" or "linux"))
        {
            throw new ArgumentException("--platform must be windows, macos or linux");
        }
        return new Options(api, values["--key"], values["--name"], platform, values["--batch"],
            double.Parse(values.GetValueOrDefault("--hours-ago", "2"), CultureInfo.InvariantCulture));
    }
}
