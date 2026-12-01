using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.Host.Reports;

/// <summary>Monthly assurance includes every applicable registered, non-revoked PC, even before its first volume fact.</summary>
public static class MonthlyDeviceCoverage
{
    public static CoverageResult Complete(CoverageResult coverage, IReadOnlyList<MonthlyDeviceScope> devices, JsonElement policy)
    {
        var rows = coverage.Rows.ToList();
        var byDeviceCheck = rows.Select((row, index) => (row, index)).GroupBy(x =>
            (x.row.CheckId, DeviceKey(x.row.SubjectKey))).ToDictionary(g => g.Key, g => g.ToArray());
        var active = policy.GetProperty("activeCheckIds").EnumerateArray().Select(c => c.GetString()).ToHashSet();
        var settings = policy.GetProperty("checks");
        foreach (var device in devices.Where(d => d.EnrolledAt <= coverage.At && (d.RevokedAt is null || d.RevokedAt > coverage.At)))
        {
            var key = device.Id.ToString();
            foreach (var check in Catalog.Checks.Where(c => c.SubjectType is "device" or "volume"))
            {
                if (check.Source == "agent" && (!active.Contains(check.CheckId) || !AgentPlatforms.Owns(device.Platform, check.CheckId))
                    || device.Platform != "windows" && check.CheckId is "SYS-002" or "SYS-003"
                    || !settings.TryGetProperty(check.CheckId, out var setting)) continue;
                if (byDeviceCheck.TryGetValue((check.CheckId, key), out var found))
                {
                    foreach (var (row, index) in found.Where(x => !x.row.ActiveAtEnd))
                        rows[index] = row with { ActiveAtEnd = true, Fresh = false, Result = null };
                    continue;
                }
                var category = setting.GetProperty("assessmentMode").GetString() == "assessed" ? "required" : "informational";
                rows.Add(new(check.SubjectType, check.SubjectType == "volume" ? key + "/unobserved" : key,
                    device.Name, check.CheckId, category, null, null, "missing_observation", null, false, false, true));
            }
        }
        // Weekly denominator semantics stay unchanged. The month uses the completed rows only for daily assurance.
        return coverage with { Rows = rows };
    }

    internal static string DeviceKey(string key) => key.Contains('/', StringComparison.Ordinal) ? key[..key.IndexOf('/', StringComparison.Ordinal)] : key;
}
