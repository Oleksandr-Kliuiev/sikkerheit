using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Agents;

public sealed record DeviceSignal(string Kind, DateTimeOffset Since, long Before, long After, int? Days = null);
public sealed record AgentPulse(DateTimeOffset? CheckedInAt, string? Version, string? PreviousVersion, DateTimeOffset? VersionSince,
    DateTimeOffset? VerifiedAt, DateTimeOffset? SupportedScanAt, long? QueueDepth, long? MemoryMiB, long? CpuSeconds,
    int? CpuPercent, string? ResourceAlert, long Starts, long Dropped, long Rejected, long Abandoned, bool ConfigRejected,
    DateTimeOffset? LastCrashAt, string[] MissingChecks, string[] Timeouts, DateTimeOffset? MeasuredAt, DeviceSignal[] Signals);

/// <summary>Bounded, server-owned telemetry inside the existing device row lock. No observations or identifiers are copied into the portal DTO.</summary>
internal sealed record AgentJournal
{
    private const string Key = "care";
    public DateTimeOffset? CheckedInAt { get; init; }
    public string? Version { get; init; }
    public string? PreviousVersion { get; init; }
    public DateTimeOffset? VersionSince { get; init; }
    public DateTimeOffset? VerifiedAt { get; init; }
    public DateTimeOffset? SupportedScanAt { get; init; }
    public DateTimeOffset? MeasuredAt { get; init; }
    public int? CpuPercent { get; init; }
    public bool HighMemory { get; init; }
    public string? ResourceAlert { get; init; }
    public string[] Requested { get; init; } = [];
    public string[] Missing { get; init; } = [];
    public string[] Timeouts { get; init; } = [];
    public int Policy { get; init; }
    public DailyVitals[] Days { get; init; } = [];

    private static AgentJournal Read(JsonElement doc) =>
        doc.TryGetProperty(Key, out var block) ? block.Deserialize<AgentJournal>()! : new();

    private static long? Number(JsonElement o, string key) =>
        o.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : null;

    private string Save(string metrics)
    {
        var data = JsonNode.Parse(metrics)!.AsObject();
        data[Key] = JsonSerializer.SerializeToNode(this);
        return data.ToJsonString();
    }

    internal static void CheckIn(Device device, string metrics, DateTimeOffset now, JsonElement configuration, string policyJson,
        string? previousVersion = null)
    {
        using var prior = JsonDocument.Parse(device.Telemetry);
        using var current = JsonDocument.Parse(metrics);
        using var policy = JsonDocument.Parse(policyJson);
        var previous = prior.RootElement;
        var next = current.RootElement;
        var state = Read(previous);
        var same = state.Version == device.AgentVersion;
        var time = (now - state.CheckedInAt)?.TotalSeconds;
        var highMemory = Number(next, "workingSetMb") >= 512;
        var consecutive = same && time is >= 60 and <= 86400;
        int? cpu = null;
        if (consecutive && Number(previous, "serviceStarts") == Number(next, "serviceStarts")
            && Number(next, "cpuSeconds") - Number(previous, "cpuSeconds") is long delta && delta >= 0)
            cpu = (int)Math.Min(100, Math.Round(100d * delta / time!.Value));
        // One full CPU core = 100%. Two consecutive high samples are required, never a single spike.
        var alert = (consecutive && highMemory && state.HighMemory, cpu >= 25 && state.CpuPercent >= 25) switch
        {
            (true, true) => "both", (true, _) => "memory", (_, true) => "cpu", _ => null,
        };
        var requested = configuration.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!).ToArray();
        var missing = policy.RootElement.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!)
            .Where(id => AgentPlatforms.Owns(device.Platform, id)).Except(requested).Order(StringComparer.Ordinal).ToArray();
        var version = configuration.GetProperty("policyVersion").GetInt32();
        var confirmed = same && version == state.Policy && !next.GetProperty("configRejected").GetBoolean()
            && requested.SequenceEqual(state.Requested);
        device.Telemetry = (state with
        {
            Version = device.AgentVersion,
            PreviousVersion = same ? state.PreviousVersion : state.Version ?? (previousVersion != device.AgentVersion ? previousVersion : null),
            VersionSince = same ? state.VersionSince : now, CheckedInAt = now, CpuPercent = cpu, ResourceAlert = alert,
            HighMemory = highMemory, Requested = requested, Missing = missing, Policy = version,
            VerifiedAt = confirmed ? state.VerifiedAt : null, SupportedScanAt = confirmed ? state.SupportedScanAt : null,
        }).Save(metrics);
    }

    internal static bool MatchesRequest(Device device, string? version, int policy, DateTimeOffset at, HashSet<string> reported)
    {
        using var metrics = JsonDocument.Parse(device.Telemetry);
        var state = Read(metrics.RootElement);
        return version is not null && state.Version == version && state.Policy == policy
            && state.SupportedScanAt == at && state.MeasuredAt == at && state.Requested.Length > 0
            && reported.SetEquals(state.Requested);
    }

    internal static void Scan(Device device, string version, int policy, DateTimeOffset at, bool full, List<ScanObservation> observations)
    {
        using var metrics = JsonDocument.Parse(device.Telemetry);
        var state = Read(metrics.RootElement);
        var accepted = state.VersionSince is { } since && at >= since.AddMinutes(-5)
            && state.Policy == policy && state.Version == version && state.Requested.Length > 0
            && state.Requested.All(id => observations.Any(o => o.CheckId == id))
            && (!metrics.RootElement.TryGetProperty("configRejected", out var bad) || !bad.GetBoolean());
        var timeouts = observations.Where(o => o.ReasonCode == "collector_timeout").Select(o => o.CheckId)
            .Distinct().Order(StringComparer.Ordinal).ToArray();
        device.Telemetry = (state with
        {
            MeasuredAt = at, Timeouts = timeouts,
            SupportedScanAt = accepted ? at : state.SupportedScanAt,
            VerifiedAt = accepted && full && state.Missing.Length == 0 ? at : state.VerifiedAt,
            Days = full ? DailyVitals.Append(state.Days, at, observations) : state.Days,
        }).Save(device.Telemetry);
    }

    internal static AgentPulse? Describe(Device device, DateTimeOffset now)
    {
        if (device.Status != "active") return null;
        using var metrics = JsonDocument.Parse(device.Telemetry);
        var data = metrics.RootElement;
        var state = Read(data);
        if (state.CheckedInAt is null && state.MeasuredAt is null) return null;
        var recent = AgentCounters.Recent(device.Telemetry, now);
        var trusted = device.ClockStatus == "ok" && device.IdentityState == "ok";
        return new AgentPulse(state.CheckedInAt, state.Version, state.PreviousVersion, state.VersionSince,
            trusted ? state.VerifiedAt : null, trusted ? state.SupportedScanAt : null,
            Number(data, "queueDepth"), Number(data, "workingSetMb"), Number(data, "cpuSeconds"), state.CpuPercent,
            state.ResourceAlert, recent.Starts, recent.Dropped, recent.Rejected, recent.Abandoned,
            data.TryGetProperty("configRejected", out var rejected) && rejected.GetBoolean(),
            data.TryGetProperty("lastCrashAt", out var crash) && crash.ValueKind == JsonValueKind.String && crash.TryGetDateTimeOffset(out var at) ? at : null,
            state.Missing, state.Timeouts, state.MeasuredAt,
            trusted && state.Days.LastOrDefault()?.At == state.MeasuredAt ? DailyVitals.Signals(state.Days, now) : []);
    }
}
