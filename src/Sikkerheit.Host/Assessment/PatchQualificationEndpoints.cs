using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed record PatchBranchAttestationCreate(int BranchBuild, string SecurityMonth, string? MonthlyKb,
    bool RequiresEsu, string Source, bool Reviewed);
public sealed record PatchEsuEvidenceCreate(DateTimeOffset ValidFrom, DateTimeOffset ValidUntil, string Source, bool Reviewed);

/// <summary>Admin attestations are explicit, auditable and revocable; verification does not fetch source URLs.</summary>
public static class PatchQualificationEndpoints
{
    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/windows-releases/attestations", CreateBranch).RequireStaff(StaffRoles.AdminOnly);
        app.MapGet("/api/v1/windows-releases/attestations", ListBranch).RequireStaff(StaffRoles.AdminOnly);
        app.MapPost("/api/v1/windows-releases/attestations/{attestationId:guid}/revoke", RevokeBranch).RequireStaff(StaffRoles.AdminOnly);
        app.MapPost("/api/v1/organizations/{organizationId:guid}/devices/{deviceId:guid}/esu-evidence", CreateEsu).RequireStaff(StaffRoles.AdminOnly);
        app.MapGet("/api/v1/organizations/{organizationId:guid}/devices/{deviceId:guid}/esu-evidence", ListEsu).RequireStaff(StaffRoles.AdminOnly);
        app.MapPost("/api/v1/organizations/{organizationId:guid}/devices/{deviceId:guid}/esu-evidence/{evidenceId:guid}/revoke", RevokeEsu)
            .RequireStaff(StaffRoles.AdminOnly);
    }

    private static async Task<IResult> ListBranch(Guid? after, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("""
            select id, branch_build, security_month, monthly_kb, requires_esu, source, verified_by, verified_at, revoked_by, revoked_at
            from patch_branch_month where id > @after order by id limit 101
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("after", after ?? Guid.Empty);
        var items = new List<BranchRow>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            items.Add(new(reader.GetGuid(0), reader.GetInt32(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.GetBoolean(4), reader.GetString(5), reader.GetGuid(6), reader.GetFieldValue<DateTimeOffset>(7),
                reader.IsDBNull(8) ? null : reader.GetGuid(8), reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9)));
        Guid? nextAfter = items.Count > 100 ? items[99].Id : null;
        return Results.Json(new { items = items.Take(100), nextAfter }, ApiJson.Options);
    }

    private static async Task<IResult> ListEsu(Guid organizationId, Guid deviceId, Guid? after, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        if (await Devices.FindAsync(scope, deviceId, forUpdate: false, ct) is null) throw new ApiProblemException(ProblemCodes.NotFound);
        await using var command = new NpgsqlCommand("""
            select id, device_id, valid_from, valid_until, source, verified_by, verified_at, revoked_by, revoked_at
            from patch_esu_evidence where organization_id = @org and device_id = @device and id > @after order by id limit 101
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("device", deviceId);
        command.Parameters.AddWithValue("after", after ?? Guid.Empty);
        var items = new List<EsuRow>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            items.Add(new(reader.GetGuid(0), reader.GetGuid(1), reader.GetFieldValue<DateTimeOffset>(2), reader.GetFieldValue<DateTimeOffset>(3),
                reader.GetString(4), reader.GetGuid(5), reader.GetFieldValue<DateTimeOffset>(6),
                reader.IsDBNull(7) ? null : reader.GetGuid(7), reader.IsDBNull(8) ? null : reader.GetFieldValue<DateTimeOffset>(8)));
        Guid? nextAfter = items.Count > 100 ? items[99].Id : null;
        return Results.Json(new { items = items.Take(100), nextAfter }, ApiJson.Options);
    }

    private sealed record BranchRow(Guid Id, int BranchBuild, string SecurityMonth, string? MonthlyKb, bool RequiresEsu,
        string Source, Guid VerifiedBy, DateTimeOffset VerifiedAt, Guid? RevokedBy, DateTimeOffset? RevokedAt);
    private sealed record EsuRow(Guid Id, Guid DeviceId, DateTimeOffset ValidFrom, DateTimeOffset ValidUntil,
        string Source, Guid VerifiedBy, DateTimeOffset VerifiedAt, Guid? RevokedBy, DateTimeOffset? RevokedAt);

    private static void RequireReview(bool reviewed, string source)
    {
        if (!reviewed || string.IsNullOrWhiteSpace(source) || source.Any(char.IsControl))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "A reviewed source is required");
    }

    private static async Task<IResult> CreateBranch(HttpContext http, RequestBodies bodies, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<PatchBranchAttestationCreate>(http, "PatchBranchAttestationCreate")).Value;
        RequireReview(body.Reviewed, body.Source);
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        if (string.CompareOrdinal(body.SecurityMonth, now.UtcDateTime.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture)) > 0)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "Future months cannot be verified");
        await using var scope = await scopes.PlatformAsync(ct);
        await using (var check = new NpgsqlCommand("""
            select (select state = 'verified' from windows_release_month where security_month = @month),
                   array(select kb from windows_release where product = 'client' and branch_build = @branch
                       and security_month = @month and kind = 'security_monthly' and state = 'verified')
            """, scope.Connection, scope.Transaction))
        {
            check.Parameters.AddWithValue("month", body.SecurityMonth);
            check.Parameters.AddWithValue("branch", body.BranchBuild);
            await using var read = await check.ExecuteReaderAsync(ct);
            await read.ReadAsync(ct);
            var verified = !read.IsDBNull(0) && read.GetBoolean(0);
            var actual = read.GetFieldValue<string[]>(1);
            if (!verified || (body.MonthlyKb is null ? actual.Length != 0 : actual.Length != 1 || actual[0] != body.MonthlyKb))
                throw new ApiProblemException(ProblemCodes.ValidationFailed, "Verified month and matching monthly KB are required");
        }
        var id = Guid.CreateVersion7();
        await using var command = new NpgsqlCommand("""
            insert into patch_branch_month (id, branch_build, security_month, monthly_kb, requires_esu, source, verified_by, verified_at)
            values (@id, @branch, @month, @kb, @esu, @source, @actor, @now)
            on conflict (branch_build, security_month) where revoked_at is null do nothing
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("branch", body.BranchBuild);
        command.Parameters.AddWithValue("month", body.SecurityMonth);
        command.Parameters.AddWithValue("kb", (object?)body.MonthlyKb ?? DBNull.Value);
        command.Parameters.AddWithValue("esu", body.RequiresEsu);
        command.Parameters.AddWithValue("source", body.Source);
        command.Parameters.AddWithValue("actor", actor.EntraUserId);
        command.Parameters.AddWithValue("now", now);
        if (await command.ExecuteNonQueryAsync(ct) != 1)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "Active attestation already exists; revoke it before replacing it");
        await scope.CommitAsync(ct);
        return Results.Json(new { id }, ApiJson.Options);
    }

    private static async Task<IResult> RevokeBranch(Guid attestationId, HttpContext http, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        await using var scope = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("""
            update patch_branch_month set revoked_at = @now, revoked_by = @actor
            where id = @id and revoked_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", attestationId);
        command.Parameters.AddWithValue("actor", actor.EntraUserId);
        command.Parameters.AddWithValue("now", clock.GetUtcNow());
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ApiProblemException(ProblemCodes.NotFound);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> CreateEsu(Guid organizationId, Guid deviceId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<PatchEsuEvidenceCreate>(http, "PatchEsuEvidenceCreate")).Value;
        RequireReview(body.Reviewed, body.Source);
        if (body.ValidFrom >= body.ValidUntil) throw new ApiProblemException(ProblemCodes.ValidationFailed, "ESU interval must be nonempty");
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct));
        if (await Devices.LockAsync(scope, deviceId, ct) is not { Status: "active", Platform: "windows" })
            throw new ApiProblemException(ProblemCodes.NotFound);
        var id = Guid.CreateVersion7();
        await using var command = new NpgsqlCommand("""
            insert into patch_esu_evidence (organization_id, id, device_id, valid_from, valid_until, source, verified_by, verified_at)
            values (@org, @id, @device, @start, @end, @source, @actor, @now)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("device", deviceId);
        command.Parameters.AddWithValue("start", body.ValidFrom.ToUniversalTime());
        command.Parameters.AddWithValue("end", body.ValidUntil.ToUniversalTime());
        command.Parameters.AddWithValue("source", body.Source);
        command.Parameters.AddWithValue("actor", actor.EntraUserId);
        command.Parameters.AddWithValue("now", now);
        await command.ExecuteNonQueryAsync(ct);
        AuditLog.Staff(scope, actor, "patch.esu_create", "patch_esu", id.ToString(), http.TraceIdentifier);
        await JobQueue.EnqueueAsync(scope, "patch_level_sweep", organizationId, null, "esu:" + id, now, ct);
        await scope.CommitAsync(ct);
        return Results.Json(new { id }, ApiJson.Options);
    }

    private static async Task<IResult> RevokeEsu(Guid organizationId, Guid deviceId, Guid evidenceId, HttpContext http,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct));
        if (await Devices.LockAsync(scope, deviceId, ct) is not { Status: "active", Platform: "windows" })
            throw new ApiProblemException(ProblemCodes.NotFound);
        await using var command = new NpgsqlCommand("""
            update patch_esu_evidence set revoked_at = @now, revoked_by = @actor
            where organization_id = @org and device_id = @device and id = @id and revoked_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("device", deviceId);
        command.Parameters.AddWithValue("id", evidenceId);
        command.Parameters.AddWithValue("actor", actor.EntraUserId);
        command.Parameters.AddWithValue("now", now);
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ApiProblemException(ProblemCodes.NotFound);
        AuditLog.Staff(scope, actor, "patch.esu_revoke", "patch_esu", evidenceId.ToString(), http.TraceIdentifier);
        await JobQueue.EnqueueAsync(scope, "patch_level_sweep", organizationId, null, "esu-revoke:" + evidenceId, now, ct);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }
}
