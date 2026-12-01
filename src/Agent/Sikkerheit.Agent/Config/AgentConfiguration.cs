using System.Globalization;
using System.Text.Json;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Config;

/// <summary>Configuration of the server (05, "API агента"): schedule, list of checks, limits and the flag of a repeated scan. No commands.</summary>
public sealed record AgentConfiguration(
    int ConfigSchemaVersion,
    int PolicyVersion,
    IReadOnlyList<string> ActiveCheckIds,
    int ScanIntervalHours,
    int CheckInIntervalHours,
    int ScanJitterMinutes,
    int MaxBatchBytes,
    long MaxBufferBytes,
    int MaxBufferDays,
    long LastAcceptedSequence,
    DateTimeOffset? LastAcceptedCompletedAt,
    string MinimumAgentVersion,
    string? PendingScanRequestId,
    DateTimeOffset ServerTime,
    // Bounded, opaque server metadata. These IDs never select collectors or become observations.
    IReadOnlyList<string>? UnsupportedCheckIds = null);

/// <summary>Strict parsing by the schema of the version of this agent: a field outside the schema rejects the whole configuration.</summary>
public sealed class ConfigurationParser(ContractSchemas schemas)
{
    /// <summary>Version of the configuration schema which this agent implements (a part of check-in).</summary>
    public const int SchemaVersion = 2;

    public bool TryParse(JsonElement body, out AgentConfiguration? configuration, out string error)
    {
        try { return ParseCore(body, out configuration, out error); }
        catch (Exception exception) when (exception is FormatException or OverflowException or InvalidOperationException)
        {
            configuration = null;
            error = "Configuration has an unsupported numeric or time value";
            return false;
        }
    }

    private bool ParseCore(JsonElement body, out AgentConfiguration? configuration, out string error)
    {
        configuration = null;
        var violations = schemas.ValidateComponent("Configuration", body);
        if (violations.Count > 0)
        {
            error = string.Join("; ", violations.Select(v => $"{v.InstanceLocation}: {v.Message}"));
            return false;
        }
        if (checked((int)Integer(body.GetProperty("configSchemaVersion"))) is not (1 or SchemaVersion))
        {
            error = "configSchemaVersion differs from the version of the agent";
            return false;
        }
        if (!AgentVersion.IsValid(body.GetProperty("minimumAgentVersion").GetString()!))
        {
            error = "minimumAgentVersion is outside the supported numeric range";
            return false;
        }
        configuration = new AgentConfiguration(
            checked((int)Integer(body.GetProperty("configSchemaVersion"))),
            checked((int)Integer(body.GetProperty("policyVersion"))),
            body.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!).ToList(),
            checked((int)Integer(body.GetProperty("scanIntervalHours"))),
            checked((int)Integer(body.GetProperty("checkInIntervalHours"))),
            checked((int)Integer(body.GetProperty("scanJitterMinutes"))),
            checked((int)Integer(body.GetProperty("maxBatchBytes"))),
            Integer(body.GetProperty("maxBufferBytes")),
            checked((int)Integer(body.GetProperty("maxBufferDays"))),
            Integer(body.GetProperty("lastAcceptedSequence")),
            Time(body.GetProperty("lastAcceptedCompletedAt")),
            body.GetProperty("minimumAgentVersion").GetString()!,
            body.GetProperty("pendingScanRequestId") is { ValueKind: JsonValueKind.String } id ? id.GetString() : null,
            Time(body.GetProperty("serverTime"))!.Value,
            body.TryGetProperty("unsupportedCheckIds", out var unsupported)
                ? unsupported.EnumerateArray().Select(x => x.GetString()!).ToArray() : []);
        error = "";
        return true;
    }

    private static long Integer(JsonElement value)
    {
        if (!value.TryGetDecimal(out var number) || number != decimal.Truncate(number)
            || number < long.MinValue || number > long.MaxValue) throw new FormatException("Unsupported integer");
        return (long)number;
    }

    private static DateTimeOffset? Time(JsonElement value) => value.ValueKind == JsonValueKind.String
        ? DateTimeOffset.Parse(value.GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal)
        : null;
}

/// <summary>Versions of the form x.y.z[-suffix]; the suffix is ignored when comparing.</summary>
public static class AgentVersion
{
    public static bool IsValid(string text) => Parse(text) is not null;
    public static int Compare(string left, string right)
    {
        var a = Parse(left); var b = Parse(right);
        return a is null ? b is null ? 0 : -1 : a.CompareTo(b);
    }

    private static Version? Parse(string text)
    {
        var core = text.Split('-', '+')[0];
        return Version.TryParse(core, out var version) && version.Build >= 0 && version.Revision < 0 ? version : null;
    }
}
