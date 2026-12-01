using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalAssetRecord(Guid Id, ExternalTarget Target, int Revision, string Status,
    DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public static class ExternalAssets
{
    public static async Task<ExternalAssetRecord> CreateAsync(DbScope scope, Guid id, ExternalTarget target,
        Guid actor, DateTimeOffset now, CancellationToken ct)
    {
        var canonical = ExternalTarget.Create(target.Kind, target.Host, target.Service, target.Port);
        if (id == Guid.Empty || actor == Guid.Empty) throw new ExternalValidationException("invalid_target");
        // Use the same lock as lifecycle changes; direct owner calls and portal mutations share one lock order.
        if (await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct) is not { Status: "active" })
            throw new ExternalValidationException("organization_inactive");
        await using (var quota = new NpgsqlCommand("""
            select count(*) from external_asset where organization_id=@org and status='active'
            """, scope.Connection, scope.Transaction))
        {
            quota.Parameters.AddWithValue("org", Organization(scope));
            await using var reader = await quota.ExecuteReaderAsync(ct);
            await reader.ReadAsync(ct);
            if (reader.GetInt64(0) >= 2000) throw new ExternalValidationException("asset_limit_exceeded");
        }
        await using var command = new NpgsqlCommand("""
            insert into external_asset(organization_id,id,kind,host,service,port,revision,status,created_at,updated_at,created_by)
            values (@org,@id,@kind,@host,@service,@port,1,'active',@now,@now,@actor)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", Organization(scope));
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("kind", canonical.Kind);
        command.Parameters.AddWithValue("host", canonical.Host);
        command.Parameters.AddWithValue("service", NpgsqlTypes.NpgsqlDbType.Text, (object?)canonical.Service ?? DBNull.Value);
        command.Parameters.AddWithValue("port", NpgsqlTypes.NpgsqlDbType.Integer, (object?)canonical.Port ?? DBNull.Value);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("actor", actor);
        await command.ExecuteNonQueryAsync(ct);
        await DomainAssessment.RefreshAsync(scope, id, now, "source_change", ct);
        return new ExternalAssetRecord(id, canonical, 1, "active", now, now);
    }

    public static async Task<ExternalAssetRecord?> FindAsync(DbScope scope, Guid id, CancellationToken ct, bool forUpdate = false)
    {
        await using var command = new NpgsqlCommand("""
            select id,kind,host,service,port,revision,status,created_at,updated_at
            from external_asset where organization_id=@org and id=@id
            """ + (forUpdate ? " for update" : ""), scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", Organization(scope));
        command.Parameters.AddWithValue("id", id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<IReadOnlyList<ExternalAssetRecord>> ListAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id,kind,host,service,port,revision,status,created_at,updated_at
            from external_asset where organization_id=@org order by created_at,id limit 2001
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", Organization(scope));
        var rows = new List<ExternalAssetRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        if (rows.Count > 2000) throw new ExternalValidationException("asset_limit_exceeded");
        return rows.AsReadOnly();
    }

    public static async Task<IReadOnlyList<ExternalAssetRecord>> PageAsync(DbScope scope, Guid after, int take, CancellationToken ct)
    {
        if (take is < 1 or > 101) throw new ExternalValidationException("invalid_page");
        await using var command = new NpgsqlCommand("""
            select id,kind,host,service,port,revision,status,created_at,updated_at
            from external_asset where organization_id=@org and id>@after order by id limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", Organization(scope)); command.Parameters.AddWithValue("after", after);
        command.Parameters.AddWithValue("take", take);
        var rows = new List<ExternalAssetRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows.AsReadOnly();
    }

    public static async Task RetireAsync(DbScope scope, Guid id, int expectedRevision, DateTimeOffset now, CancellationToken ct, Guid? actor = null)
    {
        await OrganizationLifecycle.LockAsync(scope, ct);
        await using var command = new NpgsqlCommand("""
            update external_asset set status='retired',revision=revision+1,updated_at=@now
            where organization_id=@org and id=@id and revision=@revision and status='active' and updated_at<=@now
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", Organization(scope)); command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("revision", expectedRevision); command.Parameters.AddWithValue("now", now);
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ExternalValidationException("asset_revision_conflict");
        await DomainAssessment.RefreshAsync(scope, id, now, "source_change", ct, actor);
    }

    private static ExternalAssetRecord Read(NpgsqlDataReader reader) => new(reader.GetGuid(0),
        new ExternalTarget(reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3),
            reader.IsDBNull(4) ? null : reader.GetInt32(4)), reader.GetInt32(5), reader.GetString(6),
        reader.GetFieldValue<DateTimeOffset>(7), reader.GetFieldValue<DateTimeOffset>(8));

    internal static Guid Organization(DbScope scope) =>
        scope.OrganizationId ?? throw new ExternalValidationException("organization_scope_required");
}
