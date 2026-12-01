using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sikkerheit.Agent.Status;

/// <summary>Public, machine-wide health only. Never contains identity, configuration, evidence, paths or secrets.</summary>
public sealed record LocalAgentStatus(int SchemaVersion, DateTimeOffset PublishedAt, int ProcessId, string AgentVersion,
    string State, string Connection, bool ServiceRunning, bool Scanning, DateTimeOffset? LastCheckInAt,
    DateTimeOffset? LastScanAt, int CheckInIntervalHours)
{
    public const int MaximumBytes = 4096;
    public static readonly TimeSpan MaximumAge = TimeSpan.FromMinutes(2);
    private static readonly HashSet<string> States = ["unenrolled", "enrollmentblocked", "active", "versionblocked", "suspended", "revoked", "identityconflict", "configurationrejected", "runtimeerror", "deliveryblocked"];
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 4,
        NumberHandling = JsonNumberHandling.Strict,
    };

    public byte[] Encode()
    {
        Validate();
        return JsonSerializer.SerializeToUtf8Bytes(this, Options);
    }

    public static LocalAgentStatus Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is 0 or > MaximumBytes) throw new JsonException("Invalid status size");
        using var document = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException("Object required");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in document.RootElement.EnumerateObject())
            if (!names.Add(property.Name)) throw new JsonException("Duplicate status field");
        var status = JsonSerializer.Deserialize<LocalAgentStatus>(bytes, Options) ?? throw new JsonException("Missing status");
        status.Validate();
        return status;
    }

    private void Validate()
    {
        if (SchemaVersion != 1 || ProcessId <= 0 || !States.Contains(State ?? "") || Connection is not ("unknown" or "available" or "retrying") ||
            AgentVersion is null || AgentVersion.Length is 0 or > 32 || !AgentVersion.All(c => char.IsAsciiDigit(c) || c == '.') ||
            PublishedAt.Offset != TimeSpan.Zero || PublishedAt.Year < 2026 ||
            LastCheckInAt > PublishedAt || LastScanAt > PublishedAt ||
            LastCheckInAt?.Offset is { } checkOffset && checkOffset != TimeSpan.Zero ||
            LastScanAt?.Offset is { } scanOffset && scanOffset != TimeSpan.Zero || CheckInIntervalHours is < 1 or > 24)
            throw new JsonException("Invalid status fields");
    }
}

public interface ILocalStatusPublisher
{
    void Publish(LocalAgentStatus status);
}

public enum ServicePresence { Unknown, Missing, Stopped, Running, Transitioning }
public enum StatusTone { Neutral, Positive, Warning, Error }
public sealed record StatusView(string Title, string Description, StatusTone Tone, bool Fresh, LocalAgentStatus? Snapshot);
