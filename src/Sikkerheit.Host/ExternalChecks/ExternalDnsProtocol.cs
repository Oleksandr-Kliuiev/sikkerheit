using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDnsWorkerInput(string Domain, IReadOnlyList<string> Checks,
    IReadOnlyList<ExternalDnsSnapshot> Dns, ExternalMtaPolicySnapshot? MtaStsPolicy)
{
    public string SchemaVersion => "sikkerheit-checkdmarc-input-v1";
}

public interface IExternalDnsNormalizer
{
    Task<ReadOnlyMemory<byte>> NormalizeAsync(ExternalDnsWorkerInput input, CancellationToken ct);
}

/// <summary>Mandatory authority hook: production reserves persistent budgets and fences the current lease here.</summary>
public interface IExternalDnsAuthority
{
    Task AssertActiveAsync(CancellationToken ct);
    Task ReserveAsync(string operation, string identity, CancellationToken ct);
}

internal sealed record ExternalDnsWorkerReply(bool NeedsInput, bool NeedsPolicy,
    IReadOnlyList<ExternalDnsQuestion> Questions, IReadOnlyList<JsonElement> Checks)
{
    internal static ExternalDnsWorkerReply Parse(ReadOnlyMemory<byte> bytes, IReadOnlyList<string> expected)
    {
        if (bytes.Length is 0 or > ExternalReports.MaximumBytes) throw Invalid();
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
            var root = document.RootElement;
            if (ExternalFacts.Text(root, "state") == "error") throw new ExternalValidationException("normalizer_failed");
            ExternalFacts.Closed(root, "schemaVersion", "state", "queries", "needsPolicy", "checks");
            if (ExternalFacts.Text(root, "schemaVersion") != "sikkerheit-checkdmarc-output-v1") throw Invalid();
            var state = ExternalFacts.Text(root, "state");
            if (state is not ("needs_input" or "result") || root.GetProperty("needsPolicy").ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw Invalid();
            var policy = root.GetProperty("needsPolicy").GetBoolean();
            var queries = root.GetProperty("queries"); var checks = root.GetProperty("checks");
            if (queries.ValueKind != JsonValueKind.Array || queries.GetArrayLength() > 256 || checks.ValueKind != JsonValueKind.Array) throw Invalid();
            var questions = new List<ExternalDnsQuestion>();
            foreach (var query in queries.EnumerateArray())
            {
                ExternalFacts.Closed(query, "name", "type");
                var item = ExternalDnsQuestion.Create(ExternalFacts.Text(query, "name"), ExternalFacts.Text(query, "type"));
                if (questions.Contains(item)) throw Invalid();
                questions.Add(item);
            }
            if (state == "needs_input")
            {
                if (checks.GetArrayLength() != 0 || questions.Count == 0 && !policy) throw Invalid();
                return new(true, policy, questions.AsReadOnly(), []);
            }
            if (policy || questions.Count != 0 || checks.GetArrayLength() != expected.Count) throw Invalid();
            var remaining = expected.ToHashSet(StringComparer.Ordinal); var facts = new List<JsonElement>();
            foreach (var item in checks.EnumerateArray())
            {
                ExternalFacts.Closed(item, "checkId", "status", "reasonCode", "facts");
                if (!remaining.Remove(ExternalFacts.Text(item, "checkId"))) throw Invalid();
                facts.Add(item.Clone());
            }
            return new(false, false, [], facts.AsReadOnly());
        }
        catch (JsonException) { throw Invalid(); }
        catch (InvalidOperationException) { throw Invalid(); }
        catch (KeyNotFoundException) { throw Invalid(); }
    }

    internal byte[] Report(ExternalReportBinding binding, DateTimeOffset started, DateTimeOffset completed)
    {
        if (NeedsInput) throw Invalid();
        var observed = Checks.Count(c => c.GetProperty("status").GetString() == "observed");
        var errors = Checks.Count(c => c.GetProperty("status").GetString() == "error");
        var state = observed == binding.ExpectedChecks.Count ? "completed" : observed == 0 && errors > 0 ? "failed" : "partial";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = "sikkerheit-external-result-v1", binding.OrganizationId, binding.RunId, binding.AssetId,
            binding.ScopeRevision, binding.ProfileRevision, binding.Adapter, binding.ToolVersion, binding.ToolSha256, binding.RulesRevision,
            startedAt = started, completedAt = completed, state, checks = Checks,
        }, ApiJson.Options);
        ExternalReports.Validate(bytes, binding, completed);
        return bytes;
    }

    private static ExternalValidationException Invalid() => new("invalid_worker_reply");
}
