using Npgsql;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

/// <summary>Reads only active attestations; client ESU evidence is always scoped to the locked device and organization.</summary>
public static class PatchQualificationStore
{
    /// <summary>Quarantine restored platform proofs; they require a new review after recovery.</summary>
    public static async Task QuarantineBranchProofsAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            update patch_branch_month set revoked_at = @now, revoked_by = @system where revoked_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("system", Guid.Empty);
        await command.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Quarantine restored proofs in this organization only.</summary>
    public static async Task<int> QuarantineDeviceProofsAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        var org = scope.OrganizationId ?? throw new InvalidOperationException("An organization scope is required");
        await using var command = new NpgsqlCommand("""
            update patch_esu_evidence set revoked_at = @now, revoked_by = @system
            where organization_id = @org and revoked_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("system", Guid.Empty);
        command.Parameters.AddWithValue("org", org);
        return await command.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Before a restored service reopens, replace stale SYS assessments using quarantined proofs.</summary>
    public static async Task RecalculateAfterRestoreAsync(DbScopes scopes, Guid org, DateTimeOffset now, CancellationToken ct)
    {
        List<Guid> ids;
        await using (var scope = await scopes.OrganizationAsync(org, ct))
            ids = (await Devices.ActiveAsync(scope, org, ct)).Where(d => d.Platform == "windows").Select(d => d.Id).ToList();
        foreach (var id in ids)
        {
            await using var scope = await scopes.OrganizationAsync(org, ct);
            var device = await Devices.LockAsync(scope, id, ct);
            var subject = await scope.Db.Subjects.SingleOrDefaultAsync(s => s.OrganizationId == org && s.Type == "device"
                && s.Key == id.ToString() && s.RetiredAt == null, ct);
            var policy = await Policies.CurrentAsync(scope, ct);
            if (device is null || subject is null || policy is null) continue;
            var catalog = await ReleaseCatalogStore.ViewAsync(scope, ct);
            await ServerChecks.EvaluateAsync(scope, device, subject, policy, catalog, now, "source_change",
                onlyIfChanged: true, ct, deriveCause: true);
            await scope.CommitAsync(ct);
        }
    }

    /// <summary>Recent writes and revocations are independently queued by the scheduler.</summary>
    public static async Task<IReadOnlyList<string>> RecentBranchChangesAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        var changes = new List<string>();
        await using var command = new NpgsqlCommand("""
            select id, revoked_at is not null from patch_branch_month where verified_at > @cut
            union all select id, true from patch_branch_month where revoked_at > @cut
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("cut", now - TimeSpan.FromHours(24));
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            changes.Add("coverage:" + reader.GetGuid(0) + (reader.GetBoolean(1) ? ":revoked" : ":created"));
        return changes.Distinct(StringComparer.Ordinal).ToArray();
    }

    public static async Task<PatchQualification> ReadAsync(DbScope scope, Guid deviceId, CancellationToken ct) =>
        (await ReadManyAsync(scope, [deviceId], ct))[deviceId];

    public static async Task<IReadOnlyDictionary<Guid, PatchQualification>> ReadManyAsync(DbScope scope,
        IReadOnlyCollection<Guid> deviceIds, CancellationToken ct)
    {
        var org = scope.OrganizationId ?? throw new InvalidOperationException("An organization scope is required");
        var months = new List<PatchCoverageMonth>();
        await using (var command = new NpgsqlCommand("""
            select branch_build, security_month, monthly_kb, requires_esu, verified_by, verified_at, source
            from patch_branch_month where revoked_at is null
            """, scope.Connection, scope.Transaction))
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
                months.Add(new(reader.GetInt32(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2),
                    reader.GetBoolean(3), reader.GetGuid(4), reader.GetFieldValue<DateTimeOffset>(5), reader.GetString(6)));
        var evidence = new List<PatchEsuEvidence>();
        await using (var command = new NpgsqlCommand("""
            select device_id, valid_from, valid_until, verified_by, verified_at, source
            from patch_esu_evidence where organization_id = @org and device_id = any(@devices) and revoked_at is null
            """, scope.Connection, scope.Transaction))
        {
            command.Parameters.AddWithValue("org", org);
            command.Parameters.AddWithValue("devices", deviceIds.ToArray());
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
                evidence.Add(new(reader.GetGuid(0), reader.GetFieldValue<DateTimeOffset>(1), reader.GetFieldValue<DateTimeOffset>(2),
                    reader.GetGuid(3), reader.GetFieldValue<DateTimeOffset>(4), reader.GetString(5)));
        }
        return deviceIds.Distinct().ToDictionary(id => id,
            id => new PatchQualification(id, months, evidence.Where(e => e.DeviceId == id).ToArray()));
    }
}
