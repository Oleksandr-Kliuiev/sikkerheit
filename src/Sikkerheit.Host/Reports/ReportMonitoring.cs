using System.Text.Json;
using System.Text.Json.Serialization;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// A PC registered and not revoked at period end, frozen in the snapshot (v7). LastDataAt is the last full scan before the end,
/// or the last agent observation in the end-of-period coverage when the device scanned again after the end. State: fresh (data
/// inside the freshness window), stale (older data), dormant (no contact for 14 days) or none (no data since registration).
/// </summary>
public sealed record ReportDevice(string Name, string Platform, DateTimeOffset EnrolledAt, DateTimeOffset? LastDataAt, string State,
    Guid? Id = null)
{
    [JsonIgnore]
    public bool Fresh => State == "fresh";
}

/// <summary>The sources the client actually had at period end and the windows that decide freshness; null before v7.</summary>
public sealed record ReportMonitoring(int DeviceFreshnessHours, int CloudFreshnessHours, IReadOnlyList<ReportDevice> Devices);

/// <summary>One registered device as <see cref="ReportMonitoringData.Compute"/> needs it.</summary>
public sealed record MonitoredDevice(Guid Id, string Name, string Platform, DateTimeOffset EnrolledAt, DateTimeOffset? RevokedAt,
    DateTimeOffset? LastFullScanAt, bool PresentRecently);

public static class ReportMonitoringData
{
    public const int DefaultDeviceHours = 72;
    public const int DefaultCloudHours = 48;

    /// <summary>A PC silent for longer needs an answer from the client: switch it on or tell us it is gone.</summary>
    public static readonly TimeSpan AnswerAfter = TimeSpan.FromDays(7);

    private static readonly string[] PlatformOrder = [AgentPlatforms.Windows, AgentPlatforms.MacOS, AgentPlatforms.Linux];

    private static readonly HashSet<string> AgentChecks =
        Catalog.Checks.Where(c => c.Source == "agent").Select(c => c.CheckId).ToHashSet(StringComparer.Ordinal);

    public static async Task<ReportMonitoring> ReadAsync(DbScope scope, Guid org, DateTimeOffset end, CoverageResult coverage,
        CancellationToken ct)
    {
        var (_, configuration) = await Policies.AtAsync(scope, org, end, ct);
        using var policy = JsonDocument.Parse(configuration);
        var registered = await MonthlyDeviceReads.ReadAsync(scope, org, ct);
        var current = (await Devices.ActiveAsync(scope, org, ct)).ToDictionary(d => d.Id);
        // A day with a check-in or an accepted batch in the 14 days before the end: not dormant at the end (05 «Сущности»).
        var recent = await Devices.PresenceDaysAsync(scope, org, end - Devices.DormantAfter, end, ct);
        var devices = registered.Select(d => new MonitoredDevice(d.Id, d.Name, d.Platform, d.EnrolledAt, d.RevokedAt,
            current.GetValueOrDefault(d.Id)?.LastFullScanAt, recent.ContainsKey(d.Id))).ToList();
        return Compute(coverage, devices, end, Hours(policy.RootElement, "SYS-001") ?? DefaultDeviceHours,
            CloudHours(policy.RootElement));
    }

    public static ReportMonitoring Compute(CoverageResult coverage, IReadOnlyList<MonitoredDevice> devices, DateTimeOffset end,
        int deviceHours, int cloudHours)
    {
        // Server checks are evaluated by the service (SYS-001 at evaluation time); only agent observations are data of the PC.
        var observed = coverage.Rows
            .Where(r => r is { SubjectType: "device" or "volume", ObservedAt: { } } && r.ObservedAt <= end
                        && AgentChecks.Contains(r.CheckId))
            .GroupBy(r => MonthlyDeviceCoverage.DeviceKey(r.SubjectKey), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Max(r => r.ObservedAt!.Value), StringComparer.Ordinal);
        var window = TimeSpan.FromHours(deviceHours);
        var result = devices.Where(d => d.EnrolledAt <= end && (d.RevokedAt is null || d.RevokedAt > end)).Select(d =>
        {
            // The device row holds the current scan time; after the end it no longer says what was known at the end.
            DateTimeOffset? last = d.LastFullScanAt <= end ? d.LastFullScanAt
                : observed.TryGetValue(d.Id.ToString(), out var at) ? at : null;
            var dormant = !d.PresentRecently && d.EnrolledAt < end - Devices.DormantAfter;
            var state = last is null ? "none" : dormant ? "dormant" : last > end - window ? "fresh" : "stale";
            return new ReportDevice(d.Name, d.Platform, d.EnrolledAt, last, state, d.Id);
        });
        return new(deviceHours, cloudHours, result
            .OrderBy(d => Array.IndexOf(PlatformOrder, d.Platform) is var i && i < 0 ? PlatformOrder.Length : i)
            .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Name, StringComparer.Ordinal).ToArray());
    }

    /// <summary>Microsoft 365 data is fresh only inside the shortest window of its active checks.</summary>
    private static int CloudHours(JsonElement policy) =>
        (policy.TryGetProperty("activeCheckIds", out var active) && active.ValueKind == JsonValueKind.Array
            ? active.EnumerateArray().Select(id => id.GetString()).Where(id => id?.StartsWith("M365-", StringComparison.Ordinal) == true)
                .Select(id => Hours(policy, id!)).OfType<int>().ToArray()
            : []) is { Length: > 0 } hours ? hours.Min() : DefaultCloudHours;

    private static int? Hours(JsonElement policy, string checkId) =>
        policy.TryGetProperty("checks", out var checks) && checks.TryGetProperty(checkId, out var check)
        && check.TryGetProperty("freshnessWindowHours", out var hours) && hours.TryGetInt32(out var value) && value > 0
            ? value : null;

    /// <summary>
    /// Sources the client did not have at period end, as text keys: no Microsoft 365 connection, no PCs, no Windows PCs or no
    /// Macs. Without a v7 device list the PC sources are unknown and are not claimed missing.
    /// </summary>
    public static IReadOnlyList<string> NotMonitored(ReportSnapshot snapshot)
    {
        var keys = new List<string>();
        if (snapshot.Connection.Status == "not_connected") keys.Add("sources.out.m365");
        if (snapshot.Monitoring is { } monitoring)
        {
            if (monitoring.Devices.Count == 0) keys.Add("sources.out.pcs");
            else
            {
                if (monitoring.Devices.All(d => d.Platform != AgentPlatforms.Windows)) keys.Add("sources.out.windows");
                if (monitoring.Devices.All(d => d.Platform != AgentPlatforms.MacOS)) keys.Add("sources.out.mac");
            }
        }
        return keys;
    }

    /// <summary>The last Microsoft 365 collection before the end lies inside the freshness window.</summary>
    public static bool CloudFresh(ReportSnapshot snapshot) =>
        snapshot.Connection is { Status: "active", LastCollectedAt: { } collected }
        && collected > snapshot.PeriodEnd - TimeSpan.FromHours(snapshot.Monitoring?.CloudFreshnessHours ?? DefaultCloudHours);

    /// <summary>PCs without data for longer than <see cref="AnswerAfter"/> (or never since a registration that long ago).</summary>
    public static IReadOnlyList<ReportDevice> NeedAnswer(ReportSnapshot snapshot) =>
        (snapshot.Monitoring?.Devices ?? []).Where(d => !d.Fresh && (d.LastDataAt ?? d.EnrolledAt) < snapshot.PeriodEnd - AnswerAfter)
            .ToArray();

    public static IReadOnlyList<(string Platform, int Count)> Platforms(IReadOnlyList<ReportDevice> devices) =>
        devices.GroupBy(d => d.Platform).Select(g => (g.Key, g.Count()))
            .OrderBy(p => Array.IndexOf(PlatformOrder, p.Key) is var i && i < 0 ? PlatformOrder.Length : i)
            .ThenBy(p => p.Key, StringComparer.Ordinal).ToArray();
}
