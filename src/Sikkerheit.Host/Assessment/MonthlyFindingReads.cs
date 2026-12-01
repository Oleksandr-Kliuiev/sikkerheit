using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

public sealed record MonthlyFindingWork(Guid FindingId, Guid? AssigneeId, DateTimeOffset? DueAt,
    IReadOnlyList<DateTimeOffset> Signals);

/// <summary>Recorded work, not attribution inferred from a successful check or a closed ticket.</summary>
public static class MonthlyFindingReads
{
    public static async Task<IReadOnlyList<MonthlyFindingWork>> ReadAsync(DbScope scope, Guid org,
        DateTimeOffset end, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select f.id, f.assignee_id, f.due_at,
                array(select e.occurred_at from finding_event e where e.organization_id = f.organization_id
                    and e.finding_id = f.id and e.occurred_at < @end and e.actor_id is not null
                    and e.to_workflow_state = 'in_progress'
                  union all
                  select d.updated_at from atera_ticket_delivery d where d.organization_id = f.organization_id
                    and d.finding_id = f.id and d.state = 'created' and d.updated_at < @end
                  union all
                  select f.atera_ticket_linked_at where f.atera_ticket_linked_at < @end)
            from finding f where f.organization_id = @org
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org);
        command.Parameters.AddWithValue("end", end);
        var result = new List<MonthlyFindingWork>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            result.Add(new(reader.GetGuid(0), reader.IsDBNull(1) ? null : reader.GetGuid(1),
                reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2), reader.GetFieldValue<DateTimeOffset[]>(3)));
        }
        return result;
    }
}
