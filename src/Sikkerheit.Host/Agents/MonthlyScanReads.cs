using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Agents;

public sealed record MonthlyScanSignal(string SubjectKey, DateTimeOffset RequestedAt);

public static class MonthlyScanReads
{
    public static async Task<IReadOnlyList<MonthlyScanSignal>> ReadAsync(DbScope scope, Guid org,
        DateTimeOffset from, DateTimeOffset end, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select d.id::text, r.created_at from scan_request r
            join device d on d.organization_id = r.organization_id and d.id = r.device_id
            where r.organization_id = @org and r.created_at >= @from and r.created_at < @end
              and r.state in ('delivered', 'completed')
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org);
        command.Parameters.AddWithValue("from", from);
        command.Parameters.AddWithValue("end", end);
        var result = new List<MonthlyScanSignal>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) result.Add(new(reader.GetString(0), reader.GetFieldValue<DateTimeOffset>(1)));
        return result;
    }
}
