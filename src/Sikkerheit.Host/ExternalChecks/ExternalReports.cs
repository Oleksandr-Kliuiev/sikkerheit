using System.Security.Cryptography;
using System.Text.Json;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalReportBinding(Guid OrganizationId, Guid RunId, Guid AssetId, int ScopeRevision,
    int ProfileRevision, string Adapter, string ToolVersion, string ToolSha256, string RulesRevision,
    IReadOnlyList<string> ExpectedChecks, DateTimeOffset EarliestStartedAt, DateTimeOffset ScopeExpiresAt);

public sealed record ExternalCheckFact(string CheckId, string Status, string? ReasonCode, JsonElement? Facts);
public sealed record ExternalCoverage(int Expected, int Executed, int Skipped, int Unsupported, int Errored, bool Complete);
public sealed record ValidatedExternalReport(string Digest, DateTimeOffset StartedAt, DateTimeOffset CompletedAt,
    string State, ExternalCoverage Coverage, IReadOnlyList<ExternalCheckFact> Checks);

/// <summary>
/// Validates a report against a server-owned immutable run/profile/scope. It never trusts provenance or assessment
/// supplied by a scanner. A receipt hash proves byte identity only; the caller supplies the authenticated source.
/// </summary>
public static class ExternalReports
{
    public const int MaximumBytes = 1024 * 1024;
    private static readonly Dictionary<string, string[]> Reasons = new(StringComparer.Ordinal)
    {
        ["skipped"] = ["cancelled", "not_executed", "scope_expired"],
        ["unsupported"] = ["unsupported"],
        ["error"] = ["permission_denied", "timeout", "network_error", "tool_error"],
    };

    public static ValidatedExternalReport Validate(ReadOnlyMemory<byte> bytes, ExternalReportBinding binding,
        DateTimeOffset now)
    {
        ValidateBinding(binding);
        if (bytes.Length is 0 or > MaximumBytes) throw ExternalFacts.Invalid();
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
            var root = document.RootElement;
            ExternalFacts.Closed(root, "schemaVersion", "organizationId", "runId", "assetId", "scopeRevision",
                "profileRevision", "adapter", "toolVersion", "toolSha256", "rulesRevision", "startedAt", "completedAt", "state", "checks");
            if (ExternalFacts.Text(root, "schemaVersion") != "sikkerheit-external-result-v1"
                || !SameId(root, "organizationId", binding.OrganizationId) || !SameId(root, "runId", binding.RunId)
                || !SameId(root, "assetId", binding.AssetId) || !SameNumber(root, "scopeRevision", binding.ScopeRevision)
                || !SameNumber(root, "profileRevision", binding.ProfileRevision)
                || ExternalFacts.Text(root, "adapter") != binding.Adapter
                || ExternalFacts.Text(root, "toolVersion") != binding.ToolVersion
                || ExternalFacts.Text(root, "toolSha256") != binding.ToolSha256
                || ExternalFacts.Text(root, "rulesRevision") != binding.RulesRevision)
                throw new ExternalValidationException("report_binding_mismatch");
            var started = ExternalFacts.Time(root, "startedAt"); var completed = ExternalFacts.Time(root, "completedAt");
            if (started < binding.EarliestStartedAt || completed < started || completed > now
                || completed > binding.ScopeExpiresAt || completed - started > TimeSpan.FromHours(24))
                throw new ExternalValidationException("report_time_invalid");
            var state = ExternalFacts.Text(root, "state");
            if (state is not ("completed" or "partial" or "failed" or "cancelled")) throw ExternalFacts.Invalid();
            var entries = root.GetProperty("checks");
            if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() != binding.ExpectedChecks.Count)
                throw ExternalFacts.Invalid();
            var remaining = binding.ExpectedChecks.ToHashSet(StringComparer.Ordinal);
            var checks = new List<ExternalCheckFact>();
            foreach (var item in entries.EnumerateArray())
            {
                ExternalFacts.Closed(item, "checkId", "status", "reasonCode", "facts");
                var id = ExternalFacts.Text(item, "checkId");
                if (!remaining.Remove(id)) throw ExternalFacts.Invalid();
                var status = ExternalFacts.Text(item, "status");
                if (status is not ("observed" or "skipped" or "unsupported" or "error")) throw ExternalFacts.Invalid();
                var reason = item.GetProperty("reasonCode"); var facts = item.GetProperty("facts");
                if (status == "observed")
                {
                    if (reason.ValueKind != JsonValueKind.Null) throw ExternalFacts.Invalid();
                    ExternalFacts.Validate(binding.Adapter, id, facts);
                    checks.Add(new ExternalCheckFact(id, status, null, facts.Clone()));
                }
                else
                {
                    if (facts.ValueKind != JsonValueKind.Null || reason.ValueKind != JsonValueKind.String
                        || !Reasons[status].Contains(reason.GetString(), StringComparer.Ordinal))
                        throw ExternalFacts.Invalid();
                    checks.Add(new ExternalCheckFact(id, status, reason.GetString(), null));
                }
            }
            var coverage = new ExternalCoverage(checks.Count, checks.Count(c => c.Status == "observed"),
                checks.Count(c => c.Status == "skipped"), checks.Count(c => c.Status == "unsupported"),
                checks.Count(c => c.Status == "error"), state == "completed" && checks.All(c => c.Status == "observed"));
            if (state == "completed" && coverage.Executed != coverage.Expected
                || state == "partial" && (coverage.Executed == coverage.Expected || coverage.Executed == 0 && coverage.Errored > 0)
                || state == "failed" && (coverage.Executed != 0 || coverage.Errored == 0)) throw ExternalFacts.Invalid();
            return new ValidatedExternalReport(Convert.ToHexStringLower(SHA256.HashData(bytes.Span)), started,
                completed, state, coverage, checks.AsReadOnly());
        }
        catch (JsonException) { throw ExternalFacts.Invalid(); }
        catch (InvalidOperationException) { throw ExternalFacts.Invalid(); }
        catch (KeyNotFoundException) { throw ExternalFacts.Invalid(); }
    }

    public static void ValidateBinding(ExternalReportBinding binding)
    {
        ValidateProfile(binding.Adapter, binding.ToolVersion, binding.ToolSha256, binding.RulesRevision, binding.ExpectedChecks);
        if (binding.OrganizationId == Guid.Empty || binding.RunId == Guid.Empty || binding.AssetId == Guid.Empty
            || binding.ScopeRevision < 1 || binding.ProfileRevision < 1
            || binding.ScopeExpiresAt <= binding.EarliestStartedAt)
            throw new ExternalValidationException("invalid_profile");
    }

    public static void ValidateProfile(string adapter, string version, string digest, string rules, IReadOnlyList<string> checks)
    {
        if (adapter is not ("checkdmarc" or "testssl" or "ssh-audit" or "nuclei")
            || string.IsNullOrEmpty(version) || version.Length > 80
            || !version.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+')
            || digest is null || digest.Length != 64 || digest.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f'))
            || rules is null || rules.Length != 71 || !rules.StartsWith("sha256:", StringComparison.Ordinal)
            || rules.AsSpan(7).ContainsAnyExcept("0123456789abcdef")
            || checks is null || checks.Count is < 1 or > 256
            || checks.Distinct(StringComparer.Ordinal).Count() != checks.Count
            || checks.Any(id => id is null || !ExternalFacts.IsCheckAllowed(adapter, id)))
            throw new ExternalValidationException("invalid_profile");
    }

    private static bool SameId(JsonElement root, string name, Guid expected) =>
        root.GetProperty(name).ValueKind == JsonValueKind.String && root.GetProperty(name).TryGetGuid(out var value) && value == expected;

    private static bool SameNumber(JsonElement root, string name, int expected) =>
        root.GetProperty(name).ValueKind == JsonValueKind.Number && root.GetProperty(name).TryGetInt32(out var value) && value == expected;
}
