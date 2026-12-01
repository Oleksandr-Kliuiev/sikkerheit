using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalRunRecord(Guid Id, Guid ScopeId, int ScopeRevision, DateTimeOffset CreatedAt,
    string State, DateTimeOffset? CompletedAt, DateTimeOffset? ReceivedAt, string? SourceKind, string? ReportSha256,
    string ExecutionMode = "operator");
public sealed record ExternalImportReceipt(Guid RunId, string Digest, string SourceKind, string State,
    ExternalCoverage Coverage, bool Replayed);

/// <summary>Transactional, tenant-scoped intake. An operator cannot label their own report as managed-runner evidence.</summary>
public static class ExternalIntake
{
    public static async Task<ExternalRunRecord> CreateRunAsync(DbScope scope, Guid id, Guid scopeId, int scopeRevision,
        Guid actor, DateTimeOffset now, CancellationToken ct)
        => await CreateAsync(scope, id, scopeId, scopeRevision, actor, now, "operator", ct);

    internal static Task<ExternalRunRecord> CreateManagedAsync(DbScope scope, Guid id, Guid scopeId, int scopeRevision,
        Guid actor, DateTimeOffset now, CancellationToken ct) => CreateAsync(scope, id, scopeId, scopeRevision, actor, now, "managed", ct);

    private static async Task<ExternalRunRecord> CreateAsync(DbScope scope, Guid id, Guid scopeId, int scopeRevision,
        Guid actor, DateTimeOffset now, string mode, CancellationToken ct)
    {
        if (id == Guid.Empty || actor == Guid.Empty) throw new ExternalValidationException("invalid_run");
        var existing = await FindAsync(scope, id, ct);
        if (existing is not null)
        {
            if (existing.ScopeId != scopeId || existing.ScopeRevision != scopeRevision || existing.ExecutionMode != mode)
                throw new ExternalValidationException("run_receipt_conflict");
            return existing;
        }
        await LoadBindingAsync(scope, scopeId, scopeRevision, id, now, now, ct);
        await using var command = new NpgsqlCommand("""
            insert into external_run(organization_id,id,scope_id,scope_revision,created_at,requested_by,state,execution_mode)
            values (@org,@id,@scope,@revision,@now,@actor,@state,@mode) on conflict (organization_id,id) do nothing
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("scope", scopeId); command.Parameters.AddWithValue("revision", scopeRevision);
        command.Parameters.AddWithValue("now", now); command.Parameters.AddWithValue("actor", actor);
        command.Parameters.AddWithValue("mode", mode); command.Parameters.AddWithValue("state", mode=="managed" ? "queued" : "awaiting_report");
        if (await command.ExecuteNonQueryAsync(ct) == 0)
        {
            var duplicate = await FindAsync(scope, id, ct);
            if (duplicate?.ScopeId != scopeId || duplicate.ScopeRevision != scopeRevision || duplicate.ExecutionMode != mode)
                throw new ExternalValidationException("run_receipt_conflict");
            return duplicate;
        }
        return new ExternalRunRecord(id, scopeId, scopeRevision, now, mode=="managed" ? "queued" : "awaiting_report", null, null, null, null, mode);
    }

    public static async Task<ExternalRunRecord?> FindAsync(DbScope scope, Guid id, CancellationToken ct)
    {
        await using var command = Command(scope, id, forUpdate: false);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<ExternalImportReceipt> ImportOperatorReportAsync(DbScope scope, Guid runId,
        ReadOnlyMemory<byte> bytes, DateTimeOffset now, CancellationToken ct)
    {
        if (bytes.Length is 0 or > ExternalReports.MaximumBytes) throw new ExternalValidationException("invalid_report");
        await OrganizationLifecycle.LockAsync(scope, ct);
        ExternalRunRecord run;
        string? stored;
        await using (var command = Command(scope, runId, forUpdate: true))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct)) throw new ExternalValidationException("run_not_found");
            run = Read(reader);
            stored = reader.IsDBNull(10) ? null : reader.GetString(10);
        }
        if (run.ExecutionMode!="operator") throw new ExternalValidationException("run_receipt_conflict");
        var digest = Convert.ToHexStringLower(SHA256.HashData(bytes.Span));
        if (run.ReportSha256 is not null)
        {
            if (run.ReportSha256 != digest) throw new ExternalValidationException("report_receipt_conflict");
            using var document = JsonDocument.Parse(stored!);
            var checks = document.RootElement.GetProperty("checks").EnumerateArray().ToArray();
            var coverage = new ExternalCoverage(checks.Length, checks.Count(c => c.GetProperty("status").GetString() == "observed"),
                checks.Count(c => c.GetProperty("status").GetString() == "skipped"),
                checks.Count(c => c.GetProperty("status").GetString() == "unsupported"),
                checks.Count(c => c.GetProperty("status").GetString() == "error"), run.State == "completed");
            return new ExternalImportReceipt(runId, digest, run.SourceKind!, run.State, coverage, true);
        }
        var binding = await LoadBindingAsync(scope, run.ScopeId, run.ScopeRevision, run.Id, run.CreatedAt, now, ct);
        var result = ExternalReports.Validate(bytes, binding, now);
        await using var update = new NpgsqlCommand("""
            update external_run set state=@state,completed_at=@completed,received_at=@now,source_kind='operator_provided',
                report_sha256=@digest,report=@report
            where organization_id=@org and id=@id and state='awaiting_report' and report_sha256 is null
            """, scope.Connection, scope.Transaction);
        update.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); update.Parameters.AddWithValue("id", runId);
        update.Parameters.AddWithValue("state", result.State); update.Parameters.AddWithValue("completed", result.CompletedAt);
        update.Parameters.AddWithValue("now", now); update.Parameters.AddWithValue("digest", result.Digest);
        update.Parameters.AddWithValue("report", NpgsqlDbType.Jsonb, Encoding.UTF8.GetString(bytes.Span));
        if (await update.ExecuteNonQueryAsync(ct) != 1) throw new ExternalValidationException("report_receipt_conflict");
        await DomainAssessment.RefreshAsync(scope, binding.AssetId, now, "source_change", ct);
        return new ExternalImportReceipt(runId, result.Digest, "operator_provided", result.State, result.Coverage, false);
    }

    public static async Task<IReadOnlyList<ExternalRunRecord>> PageAsync(DbScope scope, Guid? scopeId,
        Guid? after, int take, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id,scope_id,scope_revision,created_at,state,completed_at,received_at,source_kind,report_sha256,execution_mode
            from external_run where organization_id=@org and (@scope is null or scope_id=@scope)
                and (@after is null or id<@after) order by id desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope));
        command.Parameters.AddWithValue("scope", NpgsqlDbType.Uuid, (object?)scopeId ?? DBNull.Value);
        ExternalPageSql.Bind(command, take, after is { } id ? (id, 0) : null, revisions: false);
        var rows = new List<ExternalRunRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows.AsReadOnly();
    }

    internal static async Task<ExternalReportBinding> LoadBindingAsync(DbScope scope, Guid scopeId, int revision, Guid runId,
        DateTimeOffset created, DateTimeOffset now, CancellationToken ct)
    {
        var candidate = await ExternalScopes.FindAsync(scope, scopeId, revision, ct)
            ?? throw new ExternalValidationException("scope_not_found");
        var asset = await ExternalAssets.FindAsync(scope, candidate.AssetId, ct, forUpdate: true);
        var authorization = await ExternalScopes.FindAsync(scope, scopeId, revision, ct, forUpdate: true)
            ?? throw new ExternalValidationException("scope_not_found");
        if (authorization.RevokedAt is not null || authorization.QuarantinedAt is not null
            || authorization.AuthorizedFrom > now || authorization.ExpiresAt <= now
            || asset is null || asset.Status != "active" || asset.Revision != authorization.AssetRevision)
            throw new ExternalValidationException("scope_inactive");
        var profile = await ExternalProfiles.FindAsync(scope, authorization.ProfileId, authorization.ProfileRevision, ct)
            ?? throw new ExternalValidationException("profile_not_found");
        ExternalProfiles.RequireTarget(profile.Adapter, asset.Target);
        var binding = new ExternalReportBinding(ExternalAssets.Organization(scope), runId, asset.Id, authorization.Revision,
            profile.Revision, profile.Adapter, profile.ToolVersion, profile.ToolSha256, profile.RulesRevision, profile.Checks,
            created > authorization.AuthorizedFrom ? created : authorization.AuthorizedFrom, authorization.ExpiresAt);
        ExternalReports.ValidateBinding(binding);
        return binding;
    }

    internal static NpgsqlCommand Command(DbScope scope, Guid id, bool forUpdate)
    {
        var command = new NpgsqlCommand("""
            select id,scope_id,scope_revision,created_at,state,completed_at,received_at,source_kind,report_sha256,execution_mode,report::text
            from external_run where organization_id=@org and id=@id
            """ + (forUpdate ? " for update" : ""), scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("id", id);
        return command;
    }

    internal static ExternalRunRecord Read(NpgsqlDataReader r) => new(r.GetGuid(0), r.GetGuid(1), r.GetInt32(2),
        r.GetFieldValue<DateTimeOffset>(3), r.GetString(4), r.IsDBNull(5) ? null : r.GetFieldValue<DateTimeOffset>(5),
        r.IsDBNull(6) ? null : r.GetFieldValue<DateTimeOffset>(6), r.IsDBNull(7) ? null : r.GetString(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.GetString(9));
}
