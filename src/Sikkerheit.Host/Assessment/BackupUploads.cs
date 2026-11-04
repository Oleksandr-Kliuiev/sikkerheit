using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed record BackupUploadKeyCreateBody(string Label);

public sealed record BackupRestoreTestCreateBody(IReadOnlyList<string> WorkloadIds, DateTimeOffset TestedAt, string Result, string? Note);

public sealed record BackupRestoreTestDto(Guid Id, IReadOnlyList<string> WorkloadIds, DateTimeOffset TestedAt, string Result, string? Note,
    Guid RecordedBy, DateTimeOffset RecordedAt);

public sealed record BackupWorkloadDto(string Id, Guid KeyId, string KeyLabel, DateTimeOffset ObservedAt, bool Complete,
    DateTimeOffset? LastAttemptAt, string LastAttemptStatus, DateTimeOffset? LastSuccessAt, DateTimeOffset? LastRestoreTestAt,
    string LastRestoreTestResult);

public sealed record BackupUploadKeySummaryDto(
    Guid Id, string Label, string KeyPrefix, DateTimeOffset CreatedAt, Guid CreatedBy, DateTimeOffset? RevokedAt,
    DateTimeOffset? LastUsedAt, DateTimeOffset? LastObservedAt, int Workloads);

/// <summary>
/// Backup evidence uploaded by a collector with an organization upload key (05 «Загрузка доказательств бэкапа», 04 «Ключ
/// загрузки доказательств бэкапа»): keys of the portal, the upload on the agent host and the last document per key.
/// </summary>
public static class BackupUploads
{
    public const int MaxActive = 20;
    public const int MaxBodyBytes = 262144;
    private const string Scheme = "BackupUpload ";

    public static void Map(WebApplication app)
    {
        app.MapGroup("/api/v1/agent").MapPost("/backup-evidence", UploadAsync);
        var org = app.MapGroup("/api/v1/organizations/{organizationId:guid}");
        org.MapPost("/backup-upload-keys", CreateAsync).RequireStaff(StaffRoles.AdminOnly);
        org.MapGet("/backup-upload-keys", ListAsync).RequireStaff(StaffRoles.AdminOnly);
        org.MapPost("/backup-upload-keys/{keyId:guid}/revoke", RevokeAsync).RequireStaff(StaffRoles.AdminOnly);
        org.MapGet("/backup-workloads", ListWorkloadsAsync).RequireStaff(StaffRoles.All);
        org.MapPost("/backup-restore-tests", CreateRestoreTestAsync).RequireStaff(StaffRoles.Work);
    }

    /// <summary>The latest restore test of each workload: the latest testedAt, then the latest record.</summary>
    private static async Task<Dictionary<string, (DateTimeOffset At, string Result)>> RestoreTestsAsync(DbScope scope, CancellationToken ct)
    {
        var result = new Dictionary<string, (DateTimeOffset At, string Result)>(StringComparer.OrdinalIgnoreCase);
        await using var command = new NpgsqlCommand("""
            select w, t.tested_at, t.result from backup_restore_test t, unnest(t.workload_ids) w
            where t.organization_id = @org order by t.tested_at, t.recorded_at, t.id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) result[reader.GetString(0)] = (reader.GetFieldValue<DateTimeOffset>(1), reader.GetString(2));
        return result;
    }

    /// <summary>The last documents of the active keys with their key labels.</summary>
    private static async Task<List<(Guid KeyId, string Label, JsonElement Document)>> DocumentsAsync(DbScope scope, CancellationToken ct)
    {
        var documents = new List<(Guid, string, JsonElement)>();
        await using var read = new NpgsqlCommand("""
            select u.key_id, k.label, u.document::text from backup_evidence_upload u
            join backup_upload_key k on k.organization_id = u.organization_id and k.id = u.key_id
            where u.organization_id = @org and k.revoked_at is null order by u.key_id
            """, scope.Connection, scope.Transaction);
        read.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        await using var reader = await read.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            using var document = JsonDocument.Parse(reader.GetString(2));
            documents.Add((reader.GetGuid(0), reader.GetString(1), document.RootElement.Clone()));
        }
        return documents;
    }

    /// <summary>The upload: key, organization, size, schema, organization of the document; then the last document wins.</summary>
    public static async Task<IResult> UploadAsync(HttpContext http, DbScopes scopes, ContractSchemas schemas, AgentLimits limits,
        TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        var header = http.Request.Headers.Authorization.ToString();
        if (!header.StartsWith(Scheme, StringComparison.Ordinal)) throw new ApiProblemException(ProblemCodes.UploadKeyInvalid);
        var hash = AgentCrypto.Sha256Hex(header[Scheme.Length..].Trim());
        var owner = await OwnerAsync(scopes, hash, ct) ?? throw new ApiProblemException(ProblemCodes.UploadKeyInvalid);
        var (_, json) = await RequestBodies.ReadJsonAsync(http, MaxBodyBytes);
        var violations = schemas.ValidateComponent("BackupEvidenceDocument", json);
        if (violations.Count > 0)
        {
            throw new ApiProblemException(ProblemCodes.SchemaViolation, $"{violations[0].InstanceLocation} {violations[0].Message}".Trim());
        }
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(owner.OrganizationId, ct);
        var key = await KeyAsync(scope, owner.KeyId, forUpdate: true, ct);
        if (key is not { RevokedAt: null } || await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct) is not { Status: "active" })
        {
            throw new ApiProblemException(ProblemCodes.UploadKeyInvalid);
        }
        if (json.GetProperty("organizationId").GetGuid() != owner.OrganizationId)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "organizationId belongs to another organization");
        }
        var observed = json.GetProperty("observedAt").GetDateTimeOffset();
        if (observed > now + AgentRequests.ClockTolerance || !Consistent(json, observed))
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "facts are newer than observedAt or observedAt is in the future");
        }
        await using (var write = new NpgsqlCommand("""
            insert into backup_evidence_upload(organization_id, key_id, received_at, observed_at, workloads, document)
            values (@org, @key, @now, @observed, @workloads, @document::jsonb)
            on conflict (organization_id, key_id) do update
                set received_at = excluded.received_at, observed_at = excluded.observed_at,
                    workloads = excluded.workloads, document = excluded.document
                where backup_evidence_upload.observed_at <= excluded.observed_at
            """, scope.Connection, scope.Transaction))
        {
            write.Parameters.AddWithValue("org", owner.OrganizationId);
            write.Parameters.AddWithValue("key", owner.KeyId);
            write.Parameters.AddWithValue("now", now);
            write.Parameters.AddWithValue("observed", observed);
            write.Parameters.AddWithValue("workloads", json.GetProperty("workloads").GetArrayLength());
            write.Parameters.AddWithValue("document", json.GetRawText());
            await write.ExecuteNonQueryAsync(ct);
        }
        await ExecuteAsync(scope, "update backup_upload_key set last_used_at = @now where organization_id = @org and id = @key", ct,
            ("now", now), ("org", owner.OrganizationId), ("key", owner.KeyId));
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>
    /// The backup part of the organization snapshot from the last documents of its active keys, or null without one. The
    /// source is as old as its oldest document and complete only when all are; declared retention fills only empty values.
    /// </summary>
    public static async Task<JsonObject?> EvidenceAsync(DbScope scope, JsonElement? declared, CancellationToken ct)
    {
        var documents = (await DocumentsAsync(scope, ct)).Select(d => d.Document).ToList();
        if (documents.Count == 0) return null;
        var tests = await RestoreTestsAsync(scope, ct);
        var declarations = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (declared is { ValueKind: JsonValueKind.Array } list)
        {
            foreach (var item in list.EnumerateArray()) declarations[item.GetProperty("id").GetString()!] = item;
        }
        var workloads = new JsonArray();
        foreach (var row in documents.SelectMany(d => d.GetProperty("workloads").EnumerateArray()))
        {
            var node = JsonNode.Parse(row.GetRawText())!.AsObject();
            if (declarations.TryGetValue(row.GetProperty("id").GetString()!, out var declaration))
            {
                if (node["retentionDays"] is null) node["retentionDays"] = declaration.GetProperty("retentionDays").GetInt32();
                if (node["immutable"] is null && declaration.GetProperty("immutable").ValueKind is JsonValueKind.True or JsonValueKind.False)
                    node["immutable"] = declaration.GetProperty("immutable").GetBoolean();
            }
            // A technician's restore test fills the restore fields when the source has none or an older one.
            if (tests.TryGetValue(row.GetProperty("id").GetString()!, out var test)
                && (node["lastRestoreTestAt"] is null
                    || DateTimeOffset.Parse(node["lastRestoreTestAt"]!.GetValue<string>(), CultureInfo.InvariantCulture) < test.At))
            {
                node["lastRestoreTestAt"] = UtcTimeConverter.Format(test.At);
                node["lastRestoreTestResult"] = test.Result;
            }
            workloads.Add(node);
        }
        if (workloads.Count > 2000) return null;
        var providers = documents.Select(d => d.GetProperty("provider").GetString()!).Distinct(StringComparer.Ordinal).ToArray();
        return new JsonObject
        {
            ["provider"] = providers.Length == 1 ? providers[0] : "uploads",
            ["observedAt"] = UtcTimeConverter.Format(documents.Min(d => d.GetProperty("observedAt").GetDateTimeOffset())),
            ["complete"] = documents.All(d => d.GetProperty("complete").GetBoolean()),
            ["workloads"] = workloads,
        };
    }

    /// <summary>
    /// Organizations with an upload key, revoked ones included: the worker reads them besides the configured customers, so
    /// that a revoked last key ends in an observation without a source instead of the old facts staying current.
    /// </summary>
    public static async Task<IReadOnlyList<Guid>> OrganizationsAsync(DbScopes scopes, CancellationToken ct)
    {
        await using var platform = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("select organization_id from app.backup_upload_organizations()",
            platform.Connection, platform.Transaction);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new List<Guid>();
        while (await reader.ReadAsync(ct)) result.Add(reader.GetGuid(0));
        return result;
    }

    private static bool Consistent(JsonElement json, DateTimeOffset observed) =>
        json.GetProperty("workloads").EnumerateArray().All(row => new[] { "lastSuccessAt", "lastAttemptAt", "lastRestoreTestAt" }
            .All(field => row.GetProperty(field).ValueKind != JsonValueKind.String || row.GetProperty(field).GetDateTimeOffset() <= observed))
        && json.GetProperty("workloads").EnumerateArray().Select(r => r.GetProperty("id").GetString()!.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal).Count() == json.GetProperty("workloads").GetArrayLength();

    internal static async Task<(Guid OrganizationId, Guid KeyId)?> OwnerAsync(DbScopes scopes, string hash, CancellationToken ct)
    {
        await using var platform = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("select organization_id, key_id from app.backup_upload_key_owner(@hash)",
            platform.Connection, platform.Transaction);
        command.Parameters.AddWithValue("hash", hash);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? (reader.GetGuid(0), reader.GetGuid(1)) : null;
    }

    internal sealed record KeyRow(Guid Id, DateTimeOffset? RevokedAt);

    internal static async Task<KeyRow?> KeyAsync(DbScope scope, Guid keyId, bool forUpdate, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "select id, revoked_at from backup_upload_key where organization_id = @org and id = @key" + (forUpdate ? " for update" : ""),
            scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("key", keyId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new KeyRow(reader.GetGuid(0), reader.IsDBNull(1) ? null : reader.GetFieldValue<DateTimeOffset>(1)) : null;
    }

    private static async Task<int> ExecuteAsync(DbScope scope, string sql, CancellationToken ct, params (string Name, object Value)[] values)
    {
        await using var command = new NpgsqlCommand(sql, scope.Connection, scope.Transaction);
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task<IResult> CreateAsync(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var body = (await bodies.ReadAsync<BackupUploadKeyCreateBody>(http, "BackupUploadKeyCreate")).Value;
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        // The organization row serializes the creation, as for enrollment keys.
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: true, ct));
        await using (var count = new NpgsqlCommand("select count(*) from backup_upload_key where organization_id = @org and revoked_at is null",
                         scope.Connection, scope.Transaction))
        {
            count.Parameters.AddWithValue("org", organizationId);
            if ((long)(await count.ExecuteScalarAsync(ct))! >= MaxActive)
            {
                throw new ApiProblemException(ProblemCodes.ValidationFailed, "an organization has at most 20 active backup upload keys");
            }
        }
        var secret = "sikb_" + AgentCrypto.Base64Url(RandomNumberGenerator.GetBytes(32));
        var id = Guid.CreateVersion7();
        await ExecuteAsync(scope, """
            insert into backup_upload_key(organization_id, id, key_hash, key_prefix, label, created_at, created_by)
            values (@org, @id, @hash, @prefix, @label, @now, @by)
            """, ct, ("org", organizationId), ("id", id), ("hash", AgentCrypto.Sha256Hex(secret)), ("prefix", secret[..9]),
            ("label", body.Label), ("now", now), ("by", actor.EntraUserId));
        AuditLog.Staff(scope, actor, "backup_upload_key.create", "backup_upload_key", id.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(new { id, uploadKey = secret, label = body.Label, createdAt = now }, ApiJson.Options,
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> ListAsync(Guid organizationId, DbScopes scopes, Cursors cursors, string? cursor, string? limit,
        CancellationToken ct)
    {
        var size = OrganizationEndpoints.Limit(limit);
        var position = cursors.Read(cursor, "listBackupUploadKeys", organizationId, "");
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        await using var command = new NpgsqlCommand("""
            select k.id, k.label, k.key_prefix, k.created_at, k.created_by, k.revoked_at, k.last_used_at, u.observed_at,
                   coalesce(u.workloads, 0)
            from backup_upload_key k
            left join backup_evidence_upload u on u.organization_id = k.organization_id and u.key_id = k.id
            where k.organization_id = @org and (@before::timestamptz is null or k.created_at < @before
                                                or (k.created_at = @before and k.id < @beforeId))
            order by k.created_at desc, k.id desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.Add(new NpgsqlParameter("before", NpgsqlTypes.NpgsqlDbType.TimestampTz)
            { Value = position is null ? DBNull.Value : DateTimeOffset.Parse(position[0], CultureInfo.InvariantCulture) });
        command.Parameters.AddWithValue("beforeId", position is null ? Guid.Empty : Guid.Parse(position[1]));
        command.Parameters.AddWithValue("take", size + 1);
        var rows = new List<BackupUploadKeySummaryDto>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                DateTimeOffset? Time(int i) => reader.IsDBNull(i) ? null : reader.GetFieldValue<DateTimeOffset>(i);
                rows.Add(new BackupUploadKeySummaryDto(reader.GetGuid(0), reader.GetString(1), reader.GetString(2),
                    reader.GetFieldValue<DateTimeOffset>(3), reader.GetGuid(4), Time(5), Time(6), Time(7), reader.GetInt32(8)));
            }
        }
        string? next = null;
        if (rows.Count > size)
        {
            rows.RemoveAt(size);
            next = cursors.Create("listBackupUploadKeys", organizationId, "",
                [rows[^1].CreatedAt.ToString("O", CultureInfo.InvariantCulture), rows[^1].Id.ToString()]);
        }
        return Results.Json(new Page<BackupUploadKeySummaryDto>(rows, next), ApiJson.Options);
    }

    private static async Task<IResult> RevokeAsync(Guid organizationId, Guid keyId, HttpContext http, DbScopes scopes,
        ISecurityLog securityLog, TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var key = await KeyAsync(scope, keyId, forUpdate: true, ct) ?? throw new ApiProblemException(ProblemCodes.NotFound);
        if (key.RevokedAt is null)
        {
            // The record comes first (04 «Журнал безопасности»): without it the key stays active and the call answers 503.
            await SecurityRecords.AppendAsync(http, securityLog, new SecurityLogRecord(Guid.CreateVersion7(), "backup_upload_key.revoke",
                organizationId, "backup_upload_key", keyId.ToString(), now, http.TraceIdentifier, actor.EntraUserId), ct);
            await ExecuteAsync(scope, "update backup_upload_key set revoked_at = @now where organization_id = @org and id = @key", ct,
                ("now", now), ("org", organizationId), ("key", keyId));
            AuditLog.Staff(scope, actor, "backup_upload_key.revoke", "backup_upload_key", keyId.ToString(), http.TraceIdentifier);
        }
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>backup_upload_key.revoke after a restore: an active key is revoked again; a missing key needs nothing.</summary>
    public static async Task<bool> ReplayRevokeAsync(DbScope scope, SecurityLogRecord record, CancellationToken ct) =>
        Guid.TryParse(record.TargetId, out var keyId) && await ExecuteAsync(scope,
            "update backup_upload_key set revoked_at = @at where organization_id = @org and id = @key and revoked_at is null", ct,
            ("at", record.OccurredAt), ("org", scope.OrganizationId!.Value), ("key", keyId)) == 1;

    /// <summary>The key of the record is revoked or absent in the restored database (the check after the replay).</summary>
    public static async Task<bool> RevokedAsync(DbScope scope, SecurityLogRecord record, CancellationToken ct) =>
        !Guid.TryParse(record.TargetId, out var keyId) || await KeyAsync(scope, keyId, forUpdate: false, ct) is not { RevokedAt: null };

    private static async Task<IResult> ListWorkloadsAsync(Guid organizationId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var tests = await RestoreTestsAsync(scope, ct);
        DateTimeOffset? Time(JsonElement row, string name) =>
            row.GetProperty(name).ValueKind == JsonValueKind.String ? row.GetProperty(name).GetDateTimeOffset() : null;
        var items = (await DocumentsAsync(scope, ct)).SelectMany(d => d.Document.GetProperty("workloads").EnumerateArray().Select(row =>
        {
            var id = row.GetProperty("id").GetString()!;
            var test = tests.TryGetValue(id, out var value) ? value : ((DateTimeOffset At, string Result)?)null;
            return new BackupWorkloadDto(id, d.KeyId, d.Label, d.Document.GetProperty("observedAt").GetDateTimeOffset(),
                d.Document.GetProperty("complete").GetBoolean(), Time(row, "lastAttemptAt"), row.GetProperty("lastAttemptStatus").GetString()!,
                Time(row, "lastSuccessAt"), test?.At ?? Time(row, "lastRestoreTestAt"),
                test?.Result ?? row.GetProperty("lastRestoreTestResult").GetString()!);
        })).OrderBy(w => w.Id, StringComparer.Ordinal).Take(2000).ToList();
        return Results.Json(new { items }, ApiJson.Options);
    }

    private static async Task<IResult> CreateRestoreTestAsync(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var body = (await bodies.ReadAsync<BackupRestoreTestCreateBody>(http, "BackupRestoreTestCreate")).Value;
        var now = clock.GetUtcNow();
        if (body.TestedAt > now || body.TestedAt < now.AddDays(-3650))
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "testedAt must not be in the future or older than 3650 days");
        }
        if (body.WorkloadIds.Distinct(StringComparer.OrdinalIgnoreCase).Count() != body.WorkloadIds.Count)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "workloadIds must be distinct");
        }
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct));
        var id = Guid.CreateVersion7();
        await using (var insert = new NpgsqlCommand("""
            insert into backup_restore_test(organization_id, id, workload_ids, tested_at, result, note, recorded_by, recorded_at)
            values (@org, @id, @workloads, @tested, @result, @note, @by, @now)
            """, scope.Connection, scope.Transaction))
        {
            insert.Parameters.AddWithValue("org", organizationId);
            insert.Parameters.AddWithValue("id", id);
            insert.Parameters.AddWithValue("workloads", body.WorkloadIds.ToArray());
            insert.Parameters.AddWithValue("tested", body.TestedAt);
            insert.Parameters.AddWithValue("result", body.Result);
            insert.Parameters.AddWithValue("note", (object?)body.Note ?? DBNull.Value);
            insert.Parameters.AddWithValue("by", actor.EntraUserId);
            insert.Parameters.AddWithValue("now", now);
            await insert.ExecuteNonQueryAsync(ct);
        }
        AuditLog.Staff(scope, actor, "backup_restore_test.create", "backup_restore_test", id.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(new BackupRestoreTestDto(id, body.WorkloadIds, body.TestedAt, body.Result, body.Note, actor.EntraUserId, now),
            ApiJson.Options, statusCode: StatusCodes.Status201Created);
    }

    // Organization data: export, deletion (uploads before keys); directory documents use the same keys.
    public static Task ExportAsync(DbScope scope, TableRowsWriter write, CancellationToken ct) =>
        OrganizationRows.ExportAsync(scope, [("backup_upload_key", "created_at, id"), ("backup_evidence_upload", "key_id"),
            ("backup_restore_test", "recorded_at, id"), ("directory_evidence_upload", "key_id, domain")], write, ct);

    public static Task DeleteOrganizationDataAsync(DbScope scope, CancellationToken ct) =>
        OrganizationRows.DeleteAsync(scope, ["backup_restore_test", "backup_evidence_upload", "directory_evidence_upload", "backup_upload_key"], ct);
}
