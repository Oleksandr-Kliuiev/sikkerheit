using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Agents;

/// <summary>Agent-owned inventory read interface for current fact analysis and reports.</summary>
public static class CollectionSnapshots
{
    internal static IQueryable<ScanBatch> ForProjection(DbScope scope, Guid[] devices) =>
        from b in scope.Db.ScanBatches.AsNoTracking()
        join d in scope.Db.Devices.AsNoTracking() on new { b.OrganizationId, Id = b.DeviceId } equals new { d.OrganizationId, d.Id }
        where b.OrganizationId == scope.OrganizationId && devices.Contains(d.Id) && d.Status == "active"
            && d.ClockStatus == "ok" && d.IdentityState == "ok" && b.ReplacedProjection && !b.ClockInconsistent
            && b.Sequence == d.ProjectionSequence
        select b;

    internal static IQueryable<ScanBatch> ForHistory(DbScope scope, Guid[] devices, DateTimeOffset since, DateTimeOffset now) =>
        scope.Db.ScanBatches.AsNoTracking().Where(b => b.OrganizationId == scope.OrganizationId && devices.Contains(b.DeviceId)
            && !b.ClockInconsistent && b.ReceivedAt > since && b.ReceivedAt <= now && b.CompletedAt > since);

    public static async Task<IReadOnlyList<Device>> ActiveDevicesAsync(DbScope scope, int take, CancellationToken ct) =>
        await scope.Db.Devices.AsNoTracking().Where(d => d.OrganizationId == scope.OrganizationId && d.Status == "active")
            .OrderBy(d => d.Id).Take(take).ToListAsync(ct);

    public static async Task<Guid[]> ProjectionBatchesAsync(DbScope scope, CancellationToken ct) =>
        await (from batch in scope.Db.ScanBatches.AsNoTracking()
               join device in scope.Db.Devices.AsNoTracking() on new { batch.OrganizationId, Id = batch.DeviceId }
                   equals new { device.OrganizationId, device.Id }
               where device.OrganizationId == scope.OrganizationId && device.Status == "active" && batch.Sequence == device.ProjectionSequence
               select batch.Id).Take(5001).ToArrayAsync(ct);

    public static async Task<IReadOnlyDictionary<Guid, string>> NamesAsync(DbScope scope, CancellationToken ct) =>
        await scope.Db.Devices.AsNoTracking().Where(d => d.OrganizationId == scope.OrganizationId)
            .ToDictionaryAsync(d => d.Id, d => d.DisplayName, ct);
}
