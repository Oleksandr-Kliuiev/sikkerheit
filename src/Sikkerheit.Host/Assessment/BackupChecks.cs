using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

public sealed record AssessmentReason(string Code, string Subject, string? Actual = null, string? Required = null);
internal sealed record BackupCheck(JsonElement? Row, string State, IReadOnlyList<AssessmentReason> Reasons);

internal static class BackupChecks
{
    internal static Dictionary<string, BackupCheck> Evaluate(string check, JsonElement? document, JsonElement policy, DateTimeOffset now)
    {
        var expected = policy.GetProperty("expectedWorkloadIds").EnumerateArray().Select(x => x.GetString()!);
        var rows = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        var fresh = document is { } doc && AssuranceRules.Fresh(doc, policy, now);
        if (document is { } data)
        {
            foreach (var row in data.GetProperty("workloads").EnumerateArray())
            {
                if (rows.TryAdd(row.GetProperty("id").GetString()!, row)) continue;
                rows.Clear();
                fresh = false;
                break;
            }
        }
        var results = new Dictionary<string, BackupCheck>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in expected)
        {
            JsonElement? row = rows.TryGetValue(id, out var value) ? value : null;
            results[id] = fresh ? Judge(check, id, row, policy, now) : new(row, "unknown", []);
        }
        return results;
    }

    private static BackupCheck Judge(string check, string id, JsonElement? source, JsonElement policy, DateTimeOffset now)
    {
        if (source is not { } row) return new(null, "fail", [new("missing", id)]);
        var reasons = new List<AssessmentReason>();
        var restore = check == "SYS-006";
        var at = row.GetProperty(restore ? "lastRestoreTestAt" : "lastSuccessAt");
        var unknown = at.ValueKind != JsonValueKind.String || at.GetDateTimeOffset() > now;
        if (!unknown)
        {
            var limit = policy.GetProperty(restore ? "maxRestoreTestAgeDays" : "maxBackupAgeHours").GetInt32();
            var elapsed = now - at.GetDateTimeOffset();
            if (elapsed > (restore ? TimeSpan.FromDays(limit) : TimeSpan.FromHours(limit)))
                reasons.Add(new(restore ? "restoreAge" : "backupAge", id, at.GetString(), limit.ToString(CultureInfo.InvariantCulture)));
        }
        if (restore)
        {
            var result = row.GetProperty("lastRestoreTestResult").GetString();
            if (result == "failed") reasons.Add(new("restoreFailed", id));
            else if (result != "success") unknown = true;
        }
        else
        {
            var attempt = row.GetProperty("lastAttemptAt");
            var status = row.GetProperty("lastAttemptStatus").GetString();
            if (attempt.ValueKind != JsonValueKind.String || attempt.GetDateTimeOffset() > now || status == "unknown") unknown = true;
            else if (status == "failed" && (at.ValueKind != JsonValueKind.String || attempt.GetDateTimeOffset() >= at.GetDateTimeOffset()))
                reasons.Add(new("attemptFailed", id, attempt.GetString()));
            var retention = row.GetProperty("retentionDays");
            var minimum = policy.GetProperty("minimumRetentionDays").GetInt32();
            if (retention.ValueKind != JsonValueKind.Number) unknown = true;
            else if (retention.GetInt32() < minimum)
                reasons.Add(new("retention", id, retention.GetRawText(), minimum.ToString(CultureInfo.InvariantCulture)));
            if (policy.GetProperty("requireImmutable").GetBoolean())
            {
                var immutable = row.GetProperty("immutable").ValueKind;
                if (immutable == JsonValueKind.False) reasons.Add(new("immutable", id));
                else if (immutable != JsonValueKind.True) unknown = true;
            }
        }
        return new(row, reasons.Count > 0 ? "fail" : unknown ? "unknown" : "ok", reasons);
    }
}
