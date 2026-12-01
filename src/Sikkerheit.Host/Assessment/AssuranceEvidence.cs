using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

/// <summary>Collected organization assurance facts (SYS-004…SYS-009) as other modules may read them.</summary>
public static class AssuranceEvidence
{
    /// <summary>The latest collected evidence per check of the organization subject at or before <paramref name="end"/>.</summary>
    public static async Task<Dictionary<string, JsonElement>> LatestAsync(DbScope scope, Guid org, DateTimeOffset end,
        IReadOnlyList<string> checkIds, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct on (o.check_id) o.check_id, o.evidence::text
            from observation o join subject s on s.organization_id = o.organization_id and s.id = o.subject_id and s.type = 'organization'
            where o.organization_id = @org and o.check_id = any(@checks) and o.collection_status = 'collected'
                and o.evidence is not null and o.observed_at <= @end
            order by o.check_id, o.observed_at desc, o.id desc
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org);
        command.Parameters.AddWithValue("end", end);
        command.Parameters.AddWithValue("checks", checkIds.ToArray());
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            using var document = JsonDocument.Parse(reader.GetString(1));
            result[reader.GetString(0)] = document.RootElement.Clone();
        }
        return result;
    }
}
