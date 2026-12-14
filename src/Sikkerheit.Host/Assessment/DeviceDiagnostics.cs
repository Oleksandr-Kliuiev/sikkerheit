using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

public sealed record DeviceChange(DateTimeOffset At, string Kind, string? Item, string? Before, string? After);
public sealed record DeviceDiskTrend(long TotalBytes, long FreeBytes, long? ChangeBytes, int Samples,
    DateTimeOffset Since, int? EstimatedDays);
public sealed record CrashCorrelation(DateTimeOffset At, string Name, string Before, string After, int AdditionalCrashes);
public sealed record DeviceHealthReading(string Key, string Value);
public sealed record MacAppReview(string Name, string BundleId, string? Installed, string? Minimum, string Status);
public sealed record DeviceDiagnostics(DateTimeOffset AsOf, DateTimeOffset Since, bool Stale, int Scans, int TotalChanges,
    IReadOnlyList<DeviceChange> Changes, DeviceDiskTrend? Disk, IReadOnlyList<DeviceHealthReading> Readings,
    IReadOnlyList<MacAppReview> Applications, bool? ApplicationsComplete, IReadOnlyList<CrashCorrelation> Correlations);

/// <summary>History for one authorized device. Never compare different registrations, incomplete inventories or ambiguous volumes.</summary>
internal static class DeviceDiagnosticsReader
{
    private static readonly string[] HistoryChecks =
    [
        "WIN-001", "WIN-002", "WIN-003", "WIN-005", "WIN-006", "WIN-008", "WIN-011", "WIN-015", "WIN-017", "WIN-035", "WIN-036",
        "MAC-001", "MAC-002", "MAC-003", "MAC-006", "MAC-007", "MAC-008", "MAC-014", "MAC-016", "LIN-001",
    ];
    private static readonly string[] CurrentChecks =
    [
        "WIN-026", "WIN-027", "WIN-028", "WIN-029", "WIN-030", "WIN-031", "WIN-032", "WIN-033", "WIN-034",
        "MAC-011", "MAC-012", "MAC-013", "MAC-015",
    ];

    internal sealed record Sample(DateTimeOffset At, IReadOnlyDictionary<string, Fact> Items);
    internal sealed record Fact(Guid Subject, JsonElement Data);

    public static async Task<DeviceDiagnostics?> ReadAsync(DbScope scope, Guid device, Guid batch,
        JsonElement config, DateTimeOffset now, CancellationToken ct)
    {
        var org = scope.OrganizationId!.Value;
        var scans = await Devices.RecentFullScansAsync(scope, device, now, ct);
        if (scans.Count == 0 || scans[0].Id != batch) return null;
        var ids = scans.Select(b => b.Id).ToArray();
        var history = await (from o in scope.Db.Observations.AsNoTracking()
            join s in scope.Db.Subjects.AsNoTracking() on new { o.OrganizationId, Id = o.SubjectId } equals new { s.OrganizationId, s.Id }
            where o.OrganizationId == org && s.DeviceId == device && s.RetiredAt == null && o.Source == "agent"
                && o.CollectionStatus == "collected" && o.Evidence != null && o.ScanBatchId != null && ids.Contains(o.ScanBatchId.Value)
                && (HistoryChecks.Contains(o.CheckId) || (o.ScanBatchId == batch && CurrentChecks.Contains(o.CheckId)))
            select new { Batch = o.ScanBatchId!.Value, o.SubjectId, o.CheckId, o.ObservedAt, o.Evidence }).ToListAsync(ct);
        var checks = config.GetProperty("checks");
        var byScan = history.ToLookup(row => row.Batch);
        var samples = scans.Select(scan => new Sample(scan.CompletedAt, byScan[scan.Id]
            .Where(o => checks.TryGetProperty(o.CheckId, out var check) &&
                DeviceCheckReview.Fresh(o.ObservedAt, scan.CompletedAt, check.GetProperty("freshnessWindowHours").GetInt32()))
            .GroupBy(o => o.CheckId).Where(g => g.Count() == 1)
            .ToDictionary(g => g.Key, g => new Fact(g.First().SubjectId, JsonSerializer.Deserialize<JsonElement>(g.First().Evidence!)))))
            .ToList();
        var stale = byScan[batch].Any(o => samples[0].Items.ContainsKey(o.CheckId)
            && !DeviceCheckReview.Fresh(o.ObservedAt, now, checks.GetProperty(o.CheckId).GetProperty("freshnessWindowHours").GetInt32()));
        return Build(samples, checks, stale);
    }

    internal static DeviceDiagnostics Build(IReadOnlyList<Sample> newest, JsonElement checks, bool stale = false)
    {
        var current = newest[0];
        var changes = new List<DeviceChange>();
        var correlations = new List<CrashCorrelation>();
        for (var i = 0; i + 1 < newest.Count; i++)
        {
            var begin = changes.Count;
            DeviceChanges.Compare(newest[i + 1], newest[i], changes);
            if (correlations.Count < 10 && changes.Count > begin &&
                DeviceChanges.Correlate(newest[i + 1], newest[i], changes.Skip(begin)) is { } match)
                correlations.Add(match);
        }
        var readings = new List<DeviceHealthReading>();
        foreach (var (id, fact) in current.Items.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            foreach (var field in Fields(id))
            {
                if (!fact.Data.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null) continue;
                if (field == "sameUpdateFailures" && !fact.Data.TryGetProperty("lastFailedUpdate", out _)) continue;
                if (field == "sameUpdateFailures" && fact.Data.GetProperty("lastFailedUpdate").ValueKind == JsonValueKind.Null) continue;
                var text = value.ValueKind == JsonValueKind.Array
                    ? string.Join(", ", value.EnumerateArray().Select(v => v.GetString())) : value.ToString();
                if (text is { Length: > 0 and <= 256 }) readings.Add(new(id + "." + field, text));
            }
        }
        var apps = new List<MacAppReview>();
        bool? complete = null;
        if (current.Items.TryGetValue("MAC-014", out var inventory))
        {
            complete = inventory.Data.GetProperty("complete").GetBoolean();
            var targets = checks.GetProperty("MAC-014").GetProperty("parameters").GetProperty("minimumVersions").EnumerateArray().ToList();
            foreach (var product in inventory.Data.GetProperty("products").EnumerateArray())
            {
                var id = product.GetProperty("bundleId").GetString()!;
                var version = product.GetProperty("version").GetString();
                var match = targets.FirstOrDefault(t => string.Equals(id, t.GetProperty("bundleId").GetString(), StringComparison.OrdinalIgnoreCase));
                var minimum = match.ValueKind == JsonValueKind.Object ? match.GetProperty("minimumVersion").GetString() : null;
                var status = minimum is null ? "unrated" : DeviceHealthRules.CompareVersions(version, minimum) switch
                {
                    null => "unknown", < 0 => "outdated", _ => "meets",
                };
                apps.Add(new(product.GetProperty("name").GetString()!, id, version, minimum, status));
            }
        }
        var disk = Disk(newest);
        if (stale && disk is not null) disk = disk with { EstimatedDays = null };
        return new(current.At, newest[^1].At, stale, newest.Count, changes.Count, changes.Take(60).ToList(),
            disk, readings, apps.OrderByDescending(a => a.Status == "outdated").ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(), complete, correlations);
    }

    private static string[] Fields(string id) => id switch
    {
        "WIN-036" or "MAC-016" => ["model", "logicalCpus", "memoryMiB"],
        "MAC-008" => ["productVersion", "buildVersion", "architecture"],
        "MAC-007" => ["count"],
        "MAC-006" => ["automaticCheckEnabled", "automaticDownloadEnabled", "criticalUpdateInstallEnabled"],
        "WIN-026" or "MAC-011" => ["status", "drives"],
        "WIN-027" or "MAC-012" => ["present", "capacityPercent"],
        "WIN-028" => ["lastScanAt"],
        "WIN-029" => ["consecutiveFailures", "lastAttemptAt", "lastFailedUpdate", "sameUpdateFailures"],
        "WIN-030" => ["count"],
        "WIN-031" => ["checked", "stopped"],
        "WIN-032" => ["checked", "earliestExpiry", "boundCount", "boundExpiry"],
        "WIN-033" or "MAC-013" => ["lastSuccessAt", "lastFailureAt", "destinations", "withoutSnapshot", "oldestSuccessAt"],
        "WIN-034" => ["offsetSeconds"],
        "WIN-035" => ["count", "topApplication", "topCount"],
        "MAC-015" => ["lastCheckedAt", "availableUpdates"],
        _ => [],
    };

    private static DeviceDiskTrend? Disk(IReadOnlyList<Sample> newest)
    {
        var key = new[] { "WIN-001", "MAC-001", "LIN-001" }.FirstOrDefault(newest[0].Items.ContainsKey);
        if (key is null) return null;
        var disk = newest[0].Items[key];
        var total = disk.Data.GetProperty("totalBytes").GetInt64();
        var retained = new List<(DateTimeOffset At, long Free)>();
        foreach (var scan in newest)
        {
            if (!scan.Items.TryGetValue(key, out var row)) continue;
            if (row.Subject != disk.Subject || row.Data.GetProperty("totalBytes").GetInt64() != total) break;
            var free = row.Data.GetProperty("freeBytes").GetInt64();
            if (free < 0 || free > total) break;
            retained.Add((scan.At, free));
        }
        if (retained.Count == 0) return null;
        var last = retained[0];
        var first = retained[^1];
        return new(total, last.Free, retained.Count > 1 ? last.Free - first.Free : null, retained.Count, first.At, EstimateDays(retained));

    }

    internal static int? EstimateDays(IReadOnlyList<(DateTimeOffset At, long Free)> retained)
    {
        if (retained.Count < 4) return null;
        var last = retained[0];
        // One point per UTC day, so repeated manual runs do not dominate the estimate.
        var daily = retained.DistinctBy(r => r.At.UtcDateTime.Date).ToList();
        int? eta = null;
        if (daily.Count >= 4 && (last.At - daily[^1].At).TotalDays >= 3 && last.Free > 0)
        {
            var points = daily.Select(d => (X: (d.At - last.At).TotalDays, Y: (double)d.Free)).ToArray();
            var x = points.Average(v => v.X);
            var y = points.Average(v => v.Y);
            var xx = points.Sum(v => Math.Pow(v.X - x, 2));
            var yy = points.Sum(v => Math.Pow(v.Y - y, 2));
            var xy = points.Sum(v => (v.X - x) * (v.Y - y));
            if (xy < 0 && xx > 0 && yy > 0 && xy * xy / (xx * yy) >= 0.8)
            {
                var days = Math.Ceiling(last.Free / (-xy / xx));
                if (days is >= 1 and <= 365) eta = (int)days;
            }
        }
        return eta;
    }
}
