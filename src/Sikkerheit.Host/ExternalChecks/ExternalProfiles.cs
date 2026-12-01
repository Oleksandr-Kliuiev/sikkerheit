using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalProfileRecord(Guid Id, int Revision, string Adapter, string ToolVersion, string ToolSha256,
    string RulesRevision, IReadOnlyList<string> Checks);

public static class ExternalProfiles
{
    public static async Task CreateAsync(DbScope scope, ExternalProfileRecord profile, Guid actor,
        DateTimeOffset now, CancellationToken ct)
    {
        ExternalReports.ValidateProfile(profile.Adapter, profile.ToolVersion, profile.ToolSha256, profile.RulesRevision, profile.Checks);
        if (profile.Id == Guid.Empty || profile.Revision < 1 || actor == Guid.Empty)
            throw new ExternalValidationException("invalid_profile");
        await using var command = new NpgsqlCommand("""
            insert into external_profile(organization_id,id,revision,adapter,tool_version,tool_sha256,rules_revision,checks,created_at,created_by)
            values (@org,@id,@revision,@adapter,@version,@digest,@rules,@checks,@now,@actor)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("id", profile.Id); command.Parameters.AddWithValue("revision", profile.Revision);
        command.Parameters.AddWithValue("adapter", profile.Adapter); command.Parameters.AddWithValue("version", profile.ToolVersion);
        command.Parameters.AddWithValue("digest", profile.ToolSha256); command.Parameters.AddWithValue("rules", profile.RulesRevision);
        command.Parameters.AddWithValue("checks", NpgsqlDbType.Jsonb, JsonSerializer.Serialize(profile.Checks));
        command.Parameters.AddWithValue("now", now); command.Parameters.AddWithValue("actor", actor);
        await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<ExternalProfileRecord?> FindAsync(DbScope scope, Guid id, int revision, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id,revision,adapter,tool_version,tool_sha256,rules_revision,checks::text
            from external_profile where organization_id=@org and id=@id and revision=@revision
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("revision", revision);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<IReadOnlyList<ExternalProfileRecord>> PageAsync(DbScope scope, string? adapter,
        (Guid Id, int Revision)? after, int take, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id,revision,adapter,tool_version,tool_sha256,rules_revision,checks::text
            from external_profile where organization_id=@org and (@adapter is null or adapter=@adapter)
                and (@after is null or (id,revision)<(@after,@revision)) order by id desc,revision desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("adapter", NpgsqlDbType.Text, (object?)adapter ?? DBNull.Value);
        ExternalPageSql.Bind(command, take, after);
        var rows = new List<ExternalProfileRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows.AsReadOnly();
    }

    private static ExternalProfileRecord Read(NpgsqlDataReader reader)
    {
        var checks = JsonSerializer.Deserialize<string[]>(reader.GetString(6))
            ?? throw new ExternalValidationException("invalid_profile");
        return new ExternalProfileRecord(reader.GetGuid(0), reader.GetInt32(1), reader.GetString(2), reader.GetString(3),
            reader.GetString(4), reader.GetString(5), Array.AsReadOnly(checks));
    }

    internal static void RequireTarget(string adapter, ExternalTarget target)
    {
        var allowed = adapter switch
        {
            "checkdmarc" => target.Kind == "domain",
            "testssl" => target.Kind == "service" && target.Service is "https" or "tls" or "smtp_starttls" or "imap_starttls",
            "ssh-audit" => target.Kind == "service" && target.Service == "ssh",
            "nuclei" => target.Kind == "service" && target.Service is "http" or "https",
            _ => false,
        };
        if (!allowed) throw new ExternalValidationException("profile_target_mismatch");
    }
}
