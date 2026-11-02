using System.Text.Json;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.Agents;

/// <summary>
/// Whether the PCs of a customer delivered data recently (listOrganizations): a device is fresh when its last full scan
/// is younger than the smallest freshness window of the active agent checks of its platform in the current policy.
/// </summary>
public static class DeviceFreshness
{
    /// <summary>The window of the default policy for agent checks, used when a platform has no active check.</summary>
    public const int DefaultWindowHours = 72;

    private static readonly string[] PlatformOrder = ["windows", "macos", "linux"];

    public sealed record Summary(int Active, int Fresh, DateTimeOffset? LastFullScanAt, IReadOnlyList<string> Platforms);

    public static TimeSpan Window(JsonElement policy, string platform)
    {
        var settings = policy.GetProperty("checks");
        var hours = policy.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!)
            .Where(id => AgentPlatforms.Owns(platform, id))
            .Select(id => settings.TryGetProperty(id, out var setting)
                          && setting.TryGetProperty("freshnessWindowHours", out var window) ? window.GetInt32() : DefaultWindowHours)
            .DefaultIfEmpty(DefaultWindowHours).Min();
        return TimeSpan.FromHours(hours);
    }

    public static Summary Summarize(IReadOnlyList<DeviceState> devices, JsonElement policy, DateTimeOffset now) =>
        new(devices.Count,
            devices.Count(d => d.LastFullScanAt is { } scan && now - scan <= Window(policy, d.Platform)),
            devices.Max(d => d.LastFullScanAt),
            PlatformOrder.Where(p => devices.Any(d => d.Platform == p)).ToArray());
}
