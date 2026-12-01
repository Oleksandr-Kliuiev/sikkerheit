using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// One expected backup job at period end, frozen in the snapshot (v8). State and RestoreState are the SYS-005 and SYS-006
/// judgments of that job (ok, fail, unknown; RestoreState is null when SYS-006 does not watch the job). Only product, server, job
/// name and times from the saved evidence: no paths, files or event texts.
/// </summary>
public sealed record ReportBackupJob(string Product, string Server, string Job, string State, DateTimeOffset? LastSuccessAt,
    string LastAttemptStatus, int? RetentionDays, bool? Immutable, string? RestoreState, string? RestoreResult,
    DateTimeOffset? RestoreTestedAt)
{
    /// <summary>The server name as printed: it never breaks at its hyphens (K3-DC01).</summary>
    [JsonIgnore]
    public string ServerText => Server.Replace('-', '\u2011');
}

/// <summary>The backups the client asked us to watch, as they stood at period end; null when SYS-005 was not monitored.</summary>
public sealed record ReportBackups(DateTimeOffset? ObservedAt, bool Fresh, IReadOnlyList<ReportBackupJob> Jobs)
{
    [JsonIgnore]
    public int Ok => Jobs.Count(j => j.State == "ok");
    [JsonIgnore]
    public int Failed => Jobs.Count(j => j.State == "fail");
    [JsonIgnore]
    public int Unknown => Jobs.Count(j => j.State == "unknown");
}

public static class ReportBackupData
{
    public const int MaxJobs = 50;
    private static readonly Dictionary<string, string> Products = new(StringComparer.Ordinal)
        { ["veeam-vbr"] = "Veeam B&R", ["veeam-agent"] = "Veeam Agent", ["wsb"] = "Windows Server Backup" };

    public static async Task<ReportBackups?> ReadAsync(DbScope scope, Guid org, DateTimeOffset end, CoverageResult coverage,
        CancellationToken ct)
    {
        bool Watched(string check) => coverage.Rows.Any(r => r.CheckId == check && r.SubjectType == "organization" && r.ActiveAtEnd
            && r.Category is "required" or "informational");
        if (!Watched("SYS-005")) return null;
        var (_, text) = await Policies.AtAsync(scope, org, end, ct);
        using var policy = JsonDocument.Parse(text);
        var checks = policy.RootElement.GetProperty("checks");
        if (!checks.TryGetProperty("SYS-005", out var backup)) return null;
        JsonElement? restore = Watched("SYS-006") && checks.TryGetProperty("SYS-006", out var r) ? r.GetProperty("parameters") : null;
        var evidence = await AssuranceEvidence.LatestAsync(scope, org, end, ["SYS-005", "SYS-006"], ct);
        return Compute(evidence.GetValueOrDefault("SYS-005"), evidence.GetValueOrDefault("SYS-006"), backup.GetProperty("parameters"),
            restore, end);
    }

    /// <summary>The jobs of SYS-005 expectedWorkloadIds judged at <paramref name="end"/>; old facts are shown but never «ok».</summary>
    public static ReportBackups Compute(JsonElement? backup, JsonElement? restore, JsonElement backupParameters,
        JsonElement? restoreParameters, DateTimeOffset end)
    {
        // A document of another shape (an older format, a JSON null) is no source: its jobs are not measured.
        backup = Usable(backup); restore = Usable(restore);
        var fresh = backup is { } e && AssuranceRules.Fresh(e, backupParameters, end);
        var restoreFresh = restore is { } re && restoreParameters is { } rp && AssuranceRules.Fresh(re, rp, end);
        JsonElement? Row(JsonElement? document, string id) => document is { } d && d.TryGetProperty("workloads", out var rows)
            ? rows.EnumerateArray().Where(w => string.Equals(w.GetProperty("id").GetString(), id, StringComparison.OrdinalIgnoreCase))
                .Select(w => (JsonElement?)w).FirstOrDefault() : null;
        var jobs = new List<ReportBackupJob>();
        foreach (var id in backupParameters.GetProperty("expectedWorkloadIds").EnumerateArray().Select(v => v.GetString()!)
                     .OrderBy(v => v, StringComparer.Ordinal).Take(MaxJobs))
        {
            var row = Row(backup, id);
            var restoreRow = Row(restore, id) ?? row;
            var parts = id.Split(':', 3);
            jobs.Add(new ReportBackupJob(
                parts.Length == 3 ? Products.GetValueOrDefault(parts[0], parts[0]) : id,
                parts.Length == 3 ? parts[1].ToUpperInvariant() : "",
                parts.Length == 3 ? parts[2] : id,
                fresh ? AssuranceRules.BackupJobState("SYS-005", row, backupParameters, end) : "unknown",
                At(row, "lastSuccessAt"), Text(row, "lastAttemptStatus") ?? "unknown",
                row is { } x && x.GetProperty("retentionDays").ValueKind == JsonValueKind.Number ? x.GetProperty("retentionDays").GetInt32() : null,
                row is { } y && y.GetProperty("immutable").ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? y.GetProperty("immutable").GetBoolean() : null,
                restoreParameters is not { } p || !IsExpected(p, id) ? null
                    : restoreFresh ? AssuranceRules.BackupJobState("SYS-006", restoreRow, p, end) : "unknown",
                Text(restoreRow, "lastRestoreTestResult"), At(restoreRow, "lastRestoreTestAt")));
        }
        return new ReportBackups(backup is { } b ? At(b, "observedAt") : null, fresh, jobs);
    }

    private static JsonElement? Usable(JsonElement? document) => document is { ValueKind: JsonValueKind.Object } d
        && d.TryGetProperty("complete", out var complete) && complete.ValueKind is JsonValueKind.True or JsonValueKind.False
        && d.TryGetProperty("observedAt", out var observed) && observed.ValueKind is JsonValueKind.String or JsonValueKind.Null
        && d.TryGetProperty("workloads", out var rows) && rows.ValueKind == JsonValueKind.Array
        && rows.EnumerateArray().All(r => r.ValueKind == JsonValueKind.Object && r.TryGetProperty("id", out var id)
            && id.ValueKind == JsonValueKind.String && r.TryGetProperty("retentionDays", out _) && r.TryGetProperty("immutable", out _)
            && r.TryGetProperty("lastSuccessAt", out _) && r.TryGetProperty("lastAttemptAt", out _) && r.TryGetProperty("lastAttemptStatus", out _)
            && r.TryGetProperty("lastRestoreTestAt", out _) && r.TryGetProperty("lastRestoreTestResult", out _)) ? d : null;

    private static bool IsExpected(JsonElement parameters, string id) => parameters.GetProperty("expectedWorkloadIds").EnumerateArray()
        .Any(v => string.Equals(v.GetString(), id, StringComparison.OrdinalIgnoreCase));

    private static string? Text(JsonElement? row, string field) =>
        row is { } r && r.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset? At(JsonElement? row, string field) => Text(row, field) is { } s
        && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var at) ? at : null;
}
