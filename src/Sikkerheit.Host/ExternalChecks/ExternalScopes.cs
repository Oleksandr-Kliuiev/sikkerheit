using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalScopeRecord(Guid Id, int Revision, Guid AssetId, int AssetRevision, Guid ProfileId,
    int ProfileRevision, DateTimeOffset AuthorizedFrom, DateTimeOffset ExpiresAt, string AuthorityReference,
    DateTimeOffset? RevokedAt, DateTimeOffset? QuarantinedAt = null);

public static class ExternalScopes
{
    public static async Task CreateAsync(DbScope scope, ExternalScopeRecord value, Guid actor, DateTimeOffset now, CancellationToken ct)
    {
        if (value.Id == Guid.Empty || value.Revision < 1 || actor == Guid.Empty || value.RevokedAt is not null
            || value.QuarantinedAt is not null
            || value.ExpiresAt <= value.AuthorizedFrom || value.ExpiresAt <= now
            || value.ExpiresAt - value.AuthorizedFrom > TimeSpan.FromDays(366)
            || !AuthorityReference(value.AuthorityReference))
            throw new ExternalValidationException("invalid_scope");
        var asset = await ExternalAssets.FindAsync(scope, value.AssetId, ct, forUpdate: true);
        if (asset is null || asset.Status != "active" || asset.Revision != value.AssetRevision)
            throw new ExternalValidationException("asset_revision_conflict");
        var profile = await ExternalProfiles.FindAsync(scope, value.ProfileId, value.ProfileRevision, ct)
            ?? throw new ExternalValidationException("profile_not_found");
        ExternalProfiles.RequireTarget(profile.Adapter, asset.Target);
        await using var command = new NpgsqlCommand("""
            insert into external_scope(organization_id,id,revision,asset_id,asset_revision,profile_id,profile_revision,
                authorized_from,expires_at,authority_reference,created_at,created_by)
            values (@org,@id,@revision,@asset,@assetrevision,@profile,@profilerevision,@start,@expires,@authority,@now,@actor)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("id", value.Id); command.Parameters.AddWithValue("revision", value.Revision);
        command.Parameters.AddWithValue("asset", value.AssetId); command.Parameters.AddWithValue("assetrevision", value.AssetRevision);
        command.Parameters.AddWithValue("profile", value.ProfileId); command.Parameters.AddWithValue("profilerevision", value.ProfileRevision);
        command.Parameters.AddWithValue("start", value.AuthorizedFrom); command.Parameters.AddWithValue("expires", value.ExpiresAt);
        command.Parameters.AddWithValue("authority", value.AuthorityReference); command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("actor", actor);
        await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<ExternalScopeRecord?> FindAsync(DbScope scope, Guid id, int revision, CancellationToken ct,
        bool forUpdate = false)
    {
        await using var command = new NpgsqlCommand("""
            select id,revision,asset_id,asset_revision,profile_id,profile_revision,authorized_from,expires_at,authority_reference,
                revoked_at,quarantined_at
            from external_scope where organization_id=@org and id=@id and revision=@revision
            """ + (forUpdate ? " for update" : ""), scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("revision", revision);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<IReadOnlyList<ExternalScopeRecord>> PageAsync(DbScope scope, Guid? assetId,
        (Guid Id, int Revision)? after, int take, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id,revision,asset_id,asset_revision,profile_id,profile_revision,authorized_from,expires_at,authority_reference,
                revoked_at,quarantined_at
            from external_scope where organization_id=@org and (@asset is null or asset_id=@asset)
                and (@after is null or (id,revision)<(@after,@revision)) order by id desc,revision desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("asset", NpgsqlTypes.NpgsqlDbType.Uuid, (object?)assetId ?? DBNull.Value);
        ExternalPageSql.Bind(command, take, after);
        var rows = new List<ExternalScopeRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows.AsReadOnly();
    }

    private static ExternalScopeRecord Read(NpgsqlDataReader reader) =>
        new(reader.GetGuid(0), reader.GetInt32(1), reader.GetGuid(2), reader.GetInt32(3),
            reader.GetGuid(4), reader.GetInt32(5), reader.GetFieldValue<DateTimeOffset>(6), reader.GetFieldValue<DateTimeOffset>(7),
            reader.GetString(8), reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9),
            reader.IsDBNull(10) ? null : reader.GetFieldValue<DateTimeOffset>(10));

    public static async Task RevokeAsync(DbScope scope, Guid id, int revision, Guid actor, DateTimeOffset now, CancellationToken ct)
    {
        if (actor == Guid.Empty) throw new ExternalValidationException("invalid_scope");
        await using var command = new NpgsqlCommand("""
            update external_scope set revoked_at=@now,revoked_by=@actor
            where organization_id=@org and id=@id and revision=@revision and revoked_at is null and created_at<=@now
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("revision", revision); command.Parameters.AddWithValue("actor", actor);
        command.Parameters.AddWithValue("now", now);
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ExternalValidationException("scope_revision_conflict");
    }

    private static bool AuthorityReference(string value) => !string.IsNullOrEmpty(value) && value.Length <= 128
        && char.IsAsciiLetterOrDigit(value[0])
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or ':');
}
