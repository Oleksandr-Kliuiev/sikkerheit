using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalScheduleCreate(Guid IdempotencyKey, Guid ScopeId, int ScopeRevision,
    string Cadence, DateTimeOffset FirstDueAt);
public sealed record ExternalScheduleRecord(Guid Id, Guid ScopeId, int ScopeRevision, string Cadence,
    DateTimeOffset FirstDueAt, DateTimeOffset NextDueAt, DateTimeOffset CreatedAt, Guid CreatedBy,
    DateTimeOffset? DisabledAt, DateTimeOffset? QuarantinedAt, DateTimeOffset? LastDueAt, Guid? LastRunId, string? LastOutcome);

/// <summary>Immutable recurrence intent; lifecycle guards and queue progress commit in the same scoped transaction.</summary>
public static class ExternalSchedules
{
    public const int MaximumActive = 200;
    internal const string Columns = "id,scope_id,scope_revision,cadence,first_due_at,next_due_at,created_at,created_by,disabled_at,quarantined_at,last_due_at,last_run_id,last_outcome";

    public static async Task<ExternalScheduleRecord> CreateAsync(DbScope scope, Guid id, ExternalScheduleCreate value,
        Guid actor, ExternalManagedRegistry registry, TimeProvider clock, CancellationToken ct)
    {
        if ((await OrganizationLifecycle.LockAsync(scope, ct))?.Status != "active")
            throw new ExternalValidationException("organization_inactive");
        var now = clock.GetUtcNow();
        if (id == Guid.Empty || actor == Guid.Empty || value.FirstDueAt < now || value.FirstDueAt > now.AddDays(366))
            throw new ExternalValidationException("invalid_schedule");
        ExternalScheduleTime.Interval(value.Cadence);
        // Future authorizations may be scheduled, but the first slot must fit the exact authorized window.
        var binding = await ExternalIntake.LoadBindingAsync(scope, value.ScopeId, value.ScopeRevision,
            id, value.FirstDueAt, value.FirstDueAt, ct);
        registry.Require(binding);
        await using var quota = new NpgsqlCommand("""
            select count(*) from external_schedule where organization_id=@org and disabled_at is null and quarantined_at is null
            """, scope.Connection, scope.Transaction);
        quota.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        if ((long)(await quota.ExecuteScalarAsync(ct))! >= MaximumActive) throw new ExternalValidationException("execution_budget");
        await using var command = new NpgsqlCommand("""
            insert into external_schedule(organization_id,id,scope_id,scope_revision,cadence,first_due_at,next_due_at,created_at,created_by)
            values (@org,@id,@scope,@revision,@cadence,@first,@first,@now,@actor)
            """, scope.Connection, scope.Transaction);
        Bind(command, scope, id); command.Parameters.AddWithValue("scope", value.ScopeId);
        command.Parameters.AddWithValue("revision", value.ScopeRevision); command.Parameters.AddWithValue("cadence", value.Cadence);
        command.Parameters.AddWithValue("first", value.FirstDueAt); command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("actor", actor); await command.ExecuteNonQueryAsync(ct);
        return (await FindAsync(scope, id, ct))!;
    }

    public static async Task<ExternalScheduleRecord?> FindAsync(DbScope scope, Guid id, CancellationToken ct, bool forUpdate = false)
    {
        await using var command = new NpgsqlCommand($"select {Columns} from external_schedule where organization_id=@org and id=@id"
            + (forUpdate ? " for update" : ""), scope.Connection, scope.Transaction);
        Bind(command, scope, id); await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<IReadOnlyList<ExternalScheduleRecord>> PageAsync(DbScope scope, Guid? after, int take, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand($"""
            select {Columns} from external_schedule where organization_id=@org and (@after is null or id<@after)
            order by id desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        ExternalPageSql.Bind(command, take, after is { } id ? (id, 0) : null, revisions: false);
        var rows = new List<ExternalScheduleRecord>(); await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows.AsReadOnly();
    }

    public static async Task<bool> DisableAsync(DbScope scope, Guid id, Guid actor, DateTimeOffset now, CancellationToken ct)
    {
        if (actor == Guid.Empty) throw new ExternalValidationException("invalid_schedule");
        await using var command = new NpgsqlCommand("""
            update external_schedule set disabled_at=@now,disabled_by=@actor where organization_id=@org and id=@id and disabled_at is null
            """, scope.Connection, scope.Transaction);
        Bind(command, scope, id); command.Parameters.AddWithValue("actor", actor); command.Parameters.AddWithValue("now", now);
        return await command.ExecuteNonQueryAsync(ct) == 1;
    }

    internal static void Bind(NpgsqlCommand command, DbScope scope, Guid id)
    { command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id); }

    private static ExternalScheduleRecord Read(NpgsqlDataReader r) => new(r.GetGuid(0), r.GetGuid(1), r.GetInt32(2), r.GetString(3),
        r.GetFieldValue<DateTimeOffset>(4), r.GetFieldValue<DateTimeOffset>(5), r.GetFieldValue<DateTimeOffset>(6), r.GetGuid(7),
        r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8), r.IsDBNull(9) ? null : r.GetFieldValue<DateTimeOffset>(9),
        r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10), r.IsDBNull(11) ? null : r.GetGuid(11), r.IsDBNull(12) ? null : r.GetString(12));
}
