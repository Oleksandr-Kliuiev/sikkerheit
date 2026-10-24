using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Organizations;

/// <summary>An organization as other modules read it.</summary>
public sealed record OrganizationSummary(Guid Id, string Name, string Timezone, string Status, DateTimeOffset CreatedAt,
    DateTimeOffset? DeletionDueAt);

/// <summary>Lists of organizations for other modules, which do not query the organization table themselves.</summary>
public static class OrganizationDirectory
{
    /// <summary>
    /// Every organization ordered by name in the collation of the database, then by id; only for components with the
    /// read-all scope (02 «Разделение клиентов»).
    /// </summary>
    public static async Task<IReadOnlyList<OrganizationSummary>> ListAsync(DbScope all, CancellationToken ct) =>
        await all.Db.Organizations.AsNoTracking().OrderBy(o => o.Name).ThenBy(o => o.Id)
            .Select(o => new OrganizationSummary(o.Id, o.Name, o.Timezone, o.Status, o.CreatedAt, o.DeletionDueAt))
            .ToListAsync(ct);

    /// <summary>
    /// A page of the active organizations ordered as listOrganizations orders them (name in the collation of the database,
    /// then id), after the given position; only for components with the read-all scope (02 «Разделение клиентов»).
    /// </summary>
    public static async Task<IReadOnlyList<OrganizationDto>> ActivePageAsync(DbScope all, string? afterName, Guid? afterId,
        int take, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select o.id, o.name, o.timezone, o.report_language, o.status, o.deletion_due_at, o.created_at
            from organization o
            where o.status = 'active' and (@after_name::text is null or (o.name, o.id) > (@after_name::text, @after_id::uuid))
            order by o.name, o.id
            limit @take
            """, all.Connection, all.Transaction);
        command.Parameters.AddWithValue("after_name", (object?)afterName ?? DBNull.Value);
        command.Parameters.AddWithValue("after_id", (object?)afterId ?? DBNull.Value);
        command.Parameters.AddWithValue("take", take);
        var page = new List<OrganizationDto>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            page.Add(new OrganizationDto(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5),
                reader.GetFieldValue<DateTimeOffset>(6)));
        }
        return page;
    }

    /// <summary>IDs of active organizations visible in the caller's RLS scope, for actionable work queues.</summary>
    public static async Task<Guid[]> ActiveIdsAsync(DbScope scope, CancellationToken ct) =>
        await scope.Db.Organizations.AsNoTracking().Where(o => o.Status == "active").Select(o => o.Id).ToArrayAsync(ct);
}
