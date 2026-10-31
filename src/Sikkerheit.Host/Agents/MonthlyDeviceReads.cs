using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Agents;

public sealed record MonthlyDeviceScope(Guid Id, string Name, string Platform, DateTimeOffset EnrolledAt, DateTimeOffset? RevokedAt);

public static class MonthlyDeviceReads
{
    /// <summary>Historical registration scope, including a PC not seen long enough for its subjects to be retired.</summary>
    public static async Task<IReadOnlyList<MonthlyDeviceScope>> ReadAsync(DbScope scope, Guid org, CancellationToken ct) =>
        await scope.Db.Devices.AsNoTracking().Where(d => d.OrganizationId == org)
            .Select(d => new MonthlyDeviceScope(d.Id, d.DisplayName, d.Platform, d.EnrolledAt, d.RevokedAt)).ToListAsync(ct);
}
