namespace Sikkerheit.Host.Agents;

public sealed record AteraDeviceBinding(Guid OrganizationId, Guid DeviceId, long CustomerId, long AgentId,
    Guid DeviceGuid, string Platform);

public sealed class AteraInventoryOptions
{
    public bool Enabled { get; set; }
    public string? ApiKeyFile { get; set; }
    public int IntervalMinutes { get; set; } = 15;
    public int MaximumSourceAgeHours { get; set; } = 24;
    public DateTimeOffset? StopAt { get; set; }
    public List<AteraDeviceBinding> Bindings { get; set; } = [];

    public void Validate()
    {
        if (!Enabled) return;
        if (string.IsNullOrWhiteSpace(ApiKeyFile) || IntervalMinutes is < 5 or > 1440
            || MaximumSourceAgeHours is < 1 or > 48 || Bindings.Count is < 1 or > 2000
            || Bindings.Any(b => b.OrganizationId == Guid.Empty || b.DeviceId == Guid.Empty || b.DeviceGuid == Guid.Empty
                || b.CustomerId <= 0 || b.AgentId <= 0 || b.Platform is not ("windows" or "macos" or "linux"))
            || Bindings.Select(b => b.AgentId).Distinct().Count() != Bindings.Count
            || Bindings.Select(b => b.DeviceGuid).Distinct().Count() != Bindings.Count
            || Bindings.Select(b => (b.OrganizationId, b.DeviceId)).Distinct().Count() != Bindings.Count
            || Bindings.GroupBy(b => b.CustomerId).Any(g => g.Select(b => b.OrganizationId).Distinct().Count() != 1)
            || Bindings.GroupBy(b => b.OrganizationId).Any(g => g.Select(b => b.CustomerId).Distinct().Count() != 1))
            throw new InvalidOperationException("Invalid reviewed Atera inventory scope");
    }
}

public sealed record AteraPatch(string? Name, string? Class, string? KbId, string? Status);
public sealed record AteraPatchInventory(DateTimeOffset? AvailableAt, IReadOnlyList<AteraPatch>? Available,
    DateTimeOffset? InstalledAt, int? InstalledCount, string? InstalledSha256,
    IReadOnlyList<AteraSecurityInstall>? SecurityHistory = null, string? SecurityHistoryError = null);
public sealed record AteraInventoryDevice(Guid DeviceId, long AgentId, long CustomerId, Guid DeviceGuid,
    string Status, string? ErrorCode, DateTimeOffset ImportedAt, string? Name, string? OperatingSystem,
    bool? Online, DateTimeOffset? LastSeenAt, AteraPatchInventory? Patches);
public sealed record AteraInventorySnapshot(Guid RunId, DateTimeOffset StartedAt, DateTimeOffset CompletedAt,
    string State, IReadOnlyList<AteraInventoryDevice> Devices);

public sealed class AteraInventoryException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
