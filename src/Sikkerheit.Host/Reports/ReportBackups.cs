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
    DateTimeOffset? RestoreTestedAt, DateTimeOffset? LastAttemptAt = null,
    IReadOnlyList<AssessmentReason>? Reasons = null, IReadOnlyList<AssessmentReason>? RestoreReasons = null)
{
    /// <summary>The server name as printed: it never breaks at its hyphens (K3-DC01).</summary>
    [JsonIgnore]
    public string ServerText => Server.Replace('-', '\u2011');
}

public sealed record RestoreTotals(int Ok, int Failed, int Unknown, DateTimeOffset? TestedAt)
{
    [JsonIgnore] public int Total => Ok + Failed + Unknown;
}

/// <summary>The backups the client asked us to watch, as they stood at period end; null when SYS-005 was not monitored.</summary>
public sealed record ReportBackups(DateTimeOffset? ObservedAt, bool Fresh, IReadOnlyList<ReportBackupJob> Jobs,
    int? TotalOk = null, int? TotalFailed = null, int? TotalUnknown = null, RestoreTotals? Restore = null)
{
    [JsonIgnore]
    public int Total => Ok + Failed + Unknown;
    [JsonIgnore]
    public int Ok => TotalOk ?? Jobs.Count(j => j.State == "ok");
    [JsonIgnore]
    public int Failed => TotalFailed ?? Jobs.Count(j => j.State == "fail");
    [JsonIgnore]
    public int Unknown => TotalUnknown ?? Jobs.Count(j => j.State == "unknown");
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
        var backups = BackupChecks.Evaluate("SYS-005", backup, backupParameters, end);
        var restores = restoreParameters is { } rp ? BackupChecks.Evaluate("SYS-006", restore, rp, end) : null;
        var fresh = backup is { } e && AssuranceRules.Fresh(e, backupParameters, end);
        var jobs = new List<ReportBackupJob>();
        static int Order(BackupCheck? check) => check?.State switch { "fail" => 0, "unknown" => 1, _ => 2 };
        var keys = backups.Keys.OrderBy(id => id, StringComparer.Ordinal);
        if (backups.Count > MaxJobs)
            keys = keys.OrderBy(id => Math.Min(Order(backups[id]), Order(restores?.GetValueOrDefault(id))));
        foreach (var id in keys.Take(MaxJobs))
        {
            var result = backups[id];
            var restored = restores?.GetValueOrDefault(id);
            var row = result.Row;
            var restoreRow = restored?.Row;
            var parts = id.Split(':', 3);
            jobs.Add(new ReportBackupJob(
                parts.Length == 3 ? Products.GetValueOrDefault(parts[0], parts[0]) : id,
                parts.Length == 3 ? parts[1].ToUpperInvariant() : "",
                parts.Length == 3 ? parts[2] : id,
                result.State,
                At(row, "lastSuccessAt"), Text(row, "lastAttemptStatus") ?? "unknown",
                row is { } x && x.GetProperty("retentionDays").ValueKind == JsonValueKind.Number ? x.GetProperty("retentionDays").GetInt32() : null,
                row is { } y && y.GetProperty("immutable").ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? y.GetProperty("immutable").GetBoolean() : null,
                restored?.State,
                Text(restoreRow, "lastRestoreTestResult"), At(restoreRow, "lastRestoreTestAt"), At(row, "lastAttemptAt"),
                result.Reasons, restored?.Reasons));
        }
        return new ReportBackups(backup is { } b ? At(b, "observedAt") : null, fresh, jobs,
            backups.Values.Count(x => x.State == "ok"), backups.Values.Count(x => x.State == "fail"),
            backups.Values.Count(x => x.State == "unknown"),
            restores is { Count: > 0 } ? new RestoreTotals(restores.Values.Count(x => x.State == "ok"),
                restores.Values.Count(x => x.State == "fail"), restores.Values.Count(x => x.State == "unknown"),
                restores.Values.Select(x => At(x.Row, "lastRestoreTestAt")).Max()) : null);
    }

    private static JsonElement? Usable(JsonElement? document) => document is { ValueKind: JsonValueKind.Object } d
        && d.TryGetProperty("complete", out var complete) && complete.ValueKind is JsonValueKind.True or JsonValueKind.False
        && d.TryGetProperty("observedAt", out var observed) && observed.ValueKind is JsonValueKind.String or JsonValueKind.Null
        && d.TryGetProperty("workloads", out var rows) && rows.ValueKind == JsonValueKind.Array
        && rows.EnumerateArray().All(r => r.ValueKind == JsonValueKind.Object && r.TryGetProperty("id", out var id)
            && id.ValueKind == JsonValueKind.String && r.TryGetProperty("retentionDays", out _) && r.TryGetProperty("immutable", out _)
            && r.TryGetProperty("lastSuccessAt", out _) && r.TryGetProperty("lastAttemptAt", out _) && r.TryGetProperty("lastAttemptStatus", out _)
            && r.TryGetProperty("lastRestoreTestAt", out _) && r.TryGetProperty("lastRestoreTestResult", out _)) ? d : null;

    private static string? Text(JsonElement? row, string field) =>
        row is { } r && r.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset? At(JsonElement? row, string field) => Text(row, field) is { } s
        && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var at) ? at : null;
}
