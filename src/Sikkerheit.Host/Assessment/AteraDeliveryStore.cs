using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.Host.Assessment;

public static class AteraDeliveryStore
{
    public static async Task PrepareAsync(DbScope scope, AteraCustomerMapping mapping, string language, DateTimeOffset now,
        CancellationToken ct)
    {
        if (mapping.CustomerId <= 0 || mapping.TechnicianId is <= 0 || mapping.CheckIds.Any(id => !Catalog.Checks.Any(c => c.CheckId == id)))
            throw new InvalidOperationException("Invalid Atera customer/check mapping");
        var candidates = new List<(Guid Finding, Guid Event, string Check)>();
        await using (var command = new NpgsqlCommand("""
            select f.id, e.id, f.check_id from finding f
            join lateral (select id from finding_event x where x.organization_id = f.organization_id
                and x.finding_id = f.id and x.event_type in ('opened','reopened') order by x.occurred_at desc, x.id desc limit 1) e on true
            where f.organization_id = @org and f.technical_state = 'open' and f.assessment_result = 'fail'
                and f.atera_ticket_url is null
                and f.quality = 'fresh_fail' and f.workflow_state not in ('risk_accepted','suppressed')
                and f.check_id = any(@checks)
                and not exists (select 1 from atera_ticket_delivery d where d.organization_id=f.organization_id and d.opening_event_id=e.id)
            order by f.opened_at, f.id limit 50
            """, scope.Connection, scope.Transaction))
        {
            command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
            command.Parameters.AddWithValue("checks", mapping.CheckIds);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) candidates.Add((reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2)));
        }
        foreach (var item in candidates)
        {
            var title = "Sikkerheit: " + Texts.Title(item.Check, language);
            if (title.Length > 190) title = title[..190];
            await using var insert = new NpgsqlCommand("""
                insert into atera_ticket_delivery (organization_id,id,finding_id,opening_event_id,customer_id,
                    technician_id,title,state,created_at,updated_at)
                values (@org,@id,@finding,@event,@customer,@technician,@title,'pending',@now,@now)
                on conflict (organization_id,opening_event_id) do nothing
                """, scope.Connection, scope.Transaction);
            insert.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
            insert.Parameters.AddWithValue("id", Guid.CreateVersion7());
            insert.Parameters.AddWithValue("finding", item.Finding);
            insert.Parameters.AddWithValue("event", item.Event);
            insert.Parameters.AddWithValue("customer", mapping.CustomerId);
            insert.Parameters.AddWithValue("technician", NpgsqlTypes.NpgsqlDbType.Bigint, (object?)mapping.TechnicianId ?? DBNull.Value);
            insert.Parameters.AddWithValue("title", title);
            insert.Parameters.AddWithValue("now", now);
            await insert.ExecuteNonQueryAsync(ct);
        }
    }

    public static async Task<AteraDelivery?> ClaimAsync(DbScope scope, AteraCustomerMapping mapping, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            update atera_ticket_delivery d set state = 'sending', updated_at = @now where (organization_id,id) = (
                select d.organization_id,d.id from atera_ticket_delivery d join finding f
                    on f.organization_id=d.organization_id and f.id=d.finding_id
                where d.organization_id=@org and d.state='pending' and d.customer_id=@customer
                    and f.check_id=any(@checks)
                    and f.technical_state='open' and f.quality='fresh_fail' and f.assessment_result='fail'
                    and f.atera_ticket_url is null
                    and f.workflow_state not in ('risk_accepted','suppressed')
                    and d.opening_event_id=(select x.id from finding_event x where x.organization_id=f.organization_id
                        and x.finding_id=f.id and x.event_type in ('opened','reopened') order by x.occurred_at desc,x.id desc limit 1)
                order by d.created_at,d.id for update of d skip locked limit 1)
            returning d.id,d.customer_id,d.technician_id,d.title
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("customer", mapping.CustomerId);
        command.Parameters.AddWithValue("checks", mapping.CheckIds);
        command.Parameters.AddWithValue("now", now);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? new AteraDelivery(reader.GetGuid(0), scope.OrganizationId.Value, reader.GetInt64(1),
            reader.IsDBNull(2) ? null : reader.GetInt64(2), reader.GetString(3)) : null;
    }

    public static async Task CompleteAsync(DbScope scope, Guid id, string state, long? ticket, DateTimeOffset now, CancellationToken ct)
    {
        if (state is not ("created" or "uncertain" or "failed") || (state == "created") != ticket.HasValue)
            throw new ArgumentException("Invalid delivery transition");
        await using var command = new NpgsqlCommand("""
            update atera_ticket_delivery set state=@state,ticket_id=@ticket,updated_at=@now
            where organization_id=@org and id=@id and state in ('sending','uncertain')
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("state", state);
        command.Parameters.AddWithValue("ticket", NpgsqlTypes.NpgsqlDbType.Bigint, (object?)ticket ?? DBNull.Value);
        command.Parameters.AddWithValue("now", now);
        if (await command.ExecuteNonQueryAsync(ct) != 0)
            AuditLog.System(scope, "atera.delivery." + state, "atera_delivery", id.ToString(), "atera:" + id);
    }

    public static async Task<IReadOnlyList<AteraDelivery>> UncertainAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        await using (var expire = new NpgsqlCommand("""
            update atera_ticket_delivery set state='uncertain',updated_at=@now
            where organization_id=@org and state='sending' and updated_at < @cut
            """, scope.Connection, scope.Transaction))
        {
            expire.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
            expire.Parameters.AddWithValue("now", now);
            expire.Parameters.AddWithValue("cut", now.AddMinutes(-10));
            await expire.ExecuteNonQueryAsync(ct);
        }
        await using var command = new NpgsqlCommand("""
            select id,customer_id,technician_id,title from atera_ticket_delivery
            where organization_id=@org and state='uncertain' order by created_at,id limit 10
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        var result = new List<AteraDelivery>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) result.Add(new(reader.GetGuid(0), scope.OrganizationId.Value, reader.GetInt64(1),
            reader.IsDBNull(2) ? null : reader.GetInt64(2), reader.GetString(3)));
        return result;
    }
}
