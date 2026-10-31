using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

// Offline, synthetic fixture only. This executable is never registered in the deployed Host.
if (args.Length is not (4 or 5) || args.Length == 5 && args[4] != "--managed")
    throw new ArgumentException("Expected socket, private key file, image digest, evidence directory and optional --managed");
var managed = args.Length == 5;
var expectedMode = managed ? "managed" : "qualification";
var evidence = Path.GetFullPath(args[3]);
if (Directory.Exists(evidence)) throw new ArgumentException("Fresh evidence directory required");
Directory.CreateDirectory(evidence);
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(120));
var authenticationKey = await File.ReadAllBytesAsync(args[1], deadline.Token);
using var client = new ExternalDnsSocketNormalizer(args[0], args[2], authenticationKey,
    TimeProvider.System, allowQualification: !managed);
var initial = new ExternalDnsWorkerInput("example.test", ["spf"], [], null);
using (var productionClient = new ExternalDnsSocketNormalizer(args[0], args[2], authenticationKey, TimeProvider.System))
{
    if (managed)
    {
        var response = await productionClient.NormalizeAttestedAsync(initial, deadline.Token);
        if (response.Proof.ExecutionMode != "managed") throw new InvalidOperationException("managed_receipt_required");
    }
    else
    {
        try { await productionClient.NormalizeAsync(initial, deadline.Token); throw new InvalidOperationException("qualification_was_trusted"); }
        catch (ExternalValidationException error) when (error.Code == "normalizer_receipt_invalid") { }
    }
}
using (var wrongKeyClient = new ExternalDnsSocketNormalizer(args[0], args[2], new byte[32], TimeProvider.System, allowQualification: true))
{
    try { await wrongKeyClient.NormalizeAsync(initial, deadline.Token); throw new InvalidOperationException("wrong_key_was_trusted"); }
    catch (ExternalValidationException error) when (error.Code == "normalizer_receipt_invalid") { }
}
System.Security.Cryptography.CryptographicOperations.ZeroMemory(authenticationKey);
var cases = new List<object>();
foreach (var name in new[] { "synthetic-policies", "permissive-policies", "network-unavailable" })
{
    var unavailable = name == "network-unavailable"; var permissive = name == "permissive-policies";
    var normalizer = new RecordingNormalizer(client); var network = new SyntheticDnsNetwork(unavailable, permissive); var authority = new FixtureAuthority();
    var binding = new ExternalReportBinding(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, 1, "checkdmarc", "6.0.4",
        "5b17606aea365bbc52498b3e1c2705d3fdcd6ef5c8952b7fcab3bd61dc428bc2", args[2],
        ["spf", "dmarc", "mta_sts", "tls_reporting", "dnssec"], DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(3));
    var collected = await new ExternalDnsCoordinator(normalizer, network, TimeProvider.System)
        .CollectAsync(binding, "example.test", authority, deadline.Token);
    var result = ExternalReports.Validate(collected.Report, binding, DateTimeOffset.UtcNow);
    if (result.Coverage.Complete || result.Coverage.Unsupported != 1 || normalizer.Proofs.Count != collected.Normalizations
        || normalizer.Proofs.Any(p => p.ExecutionMode != expectedMode || p.ImageId != args[2])) throw new InvalidOperationException("invalid_coverage_or_receipt");
    if (unavailable)
    {
        if (result.State != "failed" || result.Coverage.Executed != 0 || result.Coverage.Errored != 4)
            throw new InvalidOperationException("transport_failure_became_facts");
    }
    else
    {
        if (result.State != "partial" || result.Coverage.Executed != 4 || result.Coverage.Errored != 0
            || result.Checks.Where(c => c.CheckId != "dnssec").Any(c => c.Facts!.Value.GetProperty("valid").GetBoolean() != true)
            || result.Checks.Single(c => c.CheckId == "spf").Facts!.Value.GetProperty("allAction").GetString() != "fail"
            || result.Checks.Single(c => c.CheckId == "dmarc").Facts!.Value.GetProperty("policy").GetString() != "reject"
            || result.Checks.Single(c => c.CheckId == "mta_sts").Facts!.Value.GetProperty("mode").GetString() != "enforce")
            throw new InvalidOperationException("synthetic_facts_mismatch");
        var authorization = result.Checks.Single(c => c.CheckId == "spf").Facts!.Value.GetProperty("authorization");
        var percentage = result.Checks.Single(c => c.CheckId == "dmarc").Facts!.Value.GetProperty("legacyPercentage");
        if (!authorization.GetProperty("complete").GetBoolean() || !percentage.GetProperty("valid").GetBoolean()
            || percentage.GetProperty("value").GetInt32() != (permissive ? 25 : 100)
            || new[] { "ipv4PassPrefixMinimum", "ipv6PassPrefixMinimum" }.Any(key => permissive
                ? authorization.GetProperty(key).GetInt32() != 0 : authorization.GetProperty(key).ValueKind != JsonValueKind.Null))
            throw new InvalidOperationException("policy_analysis_facts_mismatch");
    }
    await File.WriteAllBytesAsync(Path.Combine(evidence, name + ".json"), collected.Report, deadline.Token);
    cases.Add(new { name, result.State, result.Coverage, collected.DnsRequests, collected.PolicyRequests, collected.Normalizations,
        reservations = authority.Count, receipts = normalizer.Proofs });
}
await File.WriteAllTextAsync(Path.Combine(evidence, "result.json"), JsonSerializer.Serialize(new
{
    schemaVersion = "sikkerheit-dns-coordinator-qualification-v1", passed = true, network = "synthetic_only", imageId = args[2],
    executionMode = expectedMode, productionRejectedQualification = !managed,
    productionManagedReceiptAccepted = managed, wrongKeyRejected = true, cases,
}, ApiJson.Options), deadline.Token);
Console.WriteLine(JsonSerializer.Serialize(new { passed = true, cases = cases.Count, evidence }));

sealed class RecordingNormalizer(ExternalDnsSocketNormalizer client) : IExternalDnsNormalizer
{
    public List<ExternalNormalizationProof> Proofs { get; } = [];
    public async Task<ReadOnlyMemory<byte>> NormalizeAsync(ExternalDnsWorkerInput input, CancellationToken ct)
    {
        var result = await client.NormalizeAttestedAsync(input, ct); Proofs.Add(result.Proof); return result.Output;
    }
}

sealed class FixtureAuthority : IExternalDnsAuthority
{
    public int Count { get; private set; }
    public Task AssertActiveAsync(CancellationToken ct) { ct.ThrowIfCancellationRequested(); return Task.CompletedTask; }
    public Task ReserveAsync(string operation, string identity, CancellationToken ct)
    { ct.ThrowIfCancellationRequested(); Count++; return Task.CompletedTask; }
}

