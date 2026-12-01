using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// SYS-005/SYS-006 facts in the report: one line per backup job (product, server, job) with its last success, last run and
/// restore test. Only names and times from the saved evidence; no paths, files or event texts are in it.
/// </summary>
internal static class BackupReportFacts
{
    private const int MaxJobs = 50;
    private static readonly Dictionary<string, string> Products = new(StringComparer.Ordinal)
        { ["veeam-vbr"] = "Veeam B&R", ["veeam-agent"] = "Veeam Agent", ["wsb"] = "Windows Server Backup" };

    internal static IReadOnlyList<ReportFact> Read(string checkId, string? evidence, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        if (evidence is null) return [new(T("fact.unavailable"), unknown)];
        using var document = JsonDocument.Parse(evidence);
        var workloads = document.RootElement.TryGetProperty("workloads", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().ToArray() : [];
        if (workloads.Length == 0) return [new(T("fact.backupJobs"), T("value.none"))];
        string At(JsonElement row, string field) => row.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(v.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var at)
            ? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : unknown;
        string State(JsonElement row, string field)
        {
            var key = "backup.value." + (row.TryGetProperty(field, out var v) ? v.GetString() : "unknown");
            return ReportTexts.Has(key) ? T(key) : unknown;
        }
        var rows = new List<ReportFact>();
        foreach (var row in workloads.OrderBy(r => r.GetProperty("id").GetString(), StringComparer.Ordinal).Take(MaxJobs))
        {
            var parts = row.GetProperty("id").GetString()!.Split(':', 3);
            var label = parts.Length == 3
                ? $"{(Products.TryGetValue(parts[0], out var product) ? product : parts[0])} · {parts[1].ToUpperInvariant()} · {parts[2]}"
                : row.GetProperty("id").GetString()!;
            var value = checkId == "SYS-006"
                ? $"{T("fact.restoreTest")}: {State(row, "lastRestoreTestResult")}, {At(row, "lastRestoreTestAt")}"
                : $"{T("fact.lastBackup")}: {At(row, "lastSuccessAt")}; {T("fact.lastRun")}: {State(row, "lastAttemptStatus")}, {At(row, "lastAttemptAt")}"
                  + (row.TryGetProperty("retentionDays", out var days) && days.ValueKind == JsonValueKind.Number
                      ? $"; {T("fact.retentionDays")}: {days.GetRawText()}" : "");
            rows.Add(new(label, value));
        }
        if (workloads.Length > MaxJobs) rows.Add(new(T("fact.backupJobs"), workloads.Length.ToString(CultureInfo.InvariantCulture)));
        return rows;
    }
}
