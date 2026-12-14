using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Agents;

public sealed record MonthlyDeviceScope(Guid Id, string Name, string Platform, DateTimeOffset EnrolledAt, DateTimeOffset? RevokedAt,
    DateTimeOffset? LastSeenAt = null, DateTimeOffset? LastFullScanAt = null);

internal sealed record DeviceScanTimes(DateTimeOffset? Full, DateTimeOffset? Partial);

public static class MonthlyDeviceReads
{
    /// <summary>Historical registration scope, including a PC not seen long enough for its subjects to be retired.</summary>
    public static async Task<IReadOnlyList<MonthlyDeviceScope>> ReadAsync(DbScope scope, Guid org, CancellationToken ct) =>
        await scope.Db.Devices.AsNoTracking().Where(d => d.OrganizationId == org)
            .Select(d => new MonthlyDeviceScope(d.Id, d.DisplayName, d.Platform, d.EnrolledAt, d.RevokedAt, d.LastSeenAt,
                d.LastFullScanAt)).ToListAsync(ct);

    /// <summary>A buffered scan only became known when received. An individual check cannot establish a full scan.</summary>
    internal static async Task<IReadOnlyDictionary<Guid, DeviceScanTimes>> ScansBeforeAsync(DbScope scope, Guid org,
        DateTimeOffset end, CancellationToken ct) =>
        await scope.Db.ScanBatches.AsNoTracking()
            .Where(b => b.OrganizationId == org && !b.ClockInconsistent && b.CompletedAt < end && b.ReceivedAt < end)
            .GroupBy(b => b.DeviceId)
            .Select(g => new
            {
                Id = g.Key,
                Full = g.Max(b => b.IsFull ? (DateTimeOffset?)b.CompletedAt : null),
                Partial = g.Max(b => !b.IsFull ? (DateTimeOffset?)b.CompletedAt : null),
            })
            .ToDictionaryAsync(x => x.Id, x => new DeviceScanTimes(x.Full, x.Partial), ct);
}
