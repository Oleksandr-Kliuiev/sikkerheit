using Microsoft.EntityFrameworkCore;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Agents;

public sealed record PendingClaimBody(string Signature);
public sealed record PendingApprovalBody(string VerificationCode);

/// <summary>
/// A keyless Windows installation can request a registration, but only a portal Admin can bind it to an organization.
/// The pending request is signed by the device key; claiming it requires the same key again. Until then there is no
/// device, session, configuration or customer data for this installation.
/// </summary>
public static class PendingRegistrations
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);
    private const int MaxPending = 1000;

    public static void Map(IEndpointRouteBuilder agent, IEndpointRouteBuilder org, IEndpointRouteBuilder portal)
    {
        agent.MapPost("/pending-registrations", Request);
        agent.MapPost("/pending-registrations/{requestId:guid}/claim", Claim);
        portal.MapGet("/pending-registrations", List).RequireStaff(StaffRoles.AdminOnly);
        org.MapPost("/pending-registrations/{requestId:guid}/approve", Approve).RequireStaff(StaffRoles.AdminOnly);
    }

    private static string ClaimMessage(Guid id, Guid installationId, string thumbprint) =>
        $"sikkerheit-pending-claim-v1\n{id:D}\n{installationId:D}\n{thumbprint}";

    private static async Task<IResult> Request(HttpContext http, RequestBodies bodies, DbScopes scopes,
        Nonces nonces, AgentLimits limits, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        limits.HitPendingRegistration(http);
        var request = await bodies.ReadAsync<EnrollmentBody>(http, "PendingRegistrationRequest", AgentEnrollment.EnrollLimit);
        var body = request.Value;
        if (body.Platform != "windows" || body.PreviousKeySignature is not null)
            throw new ApiProblemException(ProblemCodes.ValidationFailed);
        using var publicKey = AgentCrypto.ImportPublicKey(body.PublicKey.X, body.PublicKey.Y)
            ?? throw new ApiProblemException(ProblemCodes.ChallengeInvalid);
        var thumbprint = AgentCrypto.Thumbprint(body.PublicKey.X, body.PublicKey.Y);
        var signed = AgentCrypto.EnrollmentString(body.Nonce, request.Json.GetProperty("registrationRequestId").GetString()!,
            request.Json.GetProperty("installationId").GetString()!, body.MachineFingerprint, body.KeyProtection, thumbprint, body.Platform);
        if (!AgentCrypto.Verify(publicKey, signed, body.Signature))
            throw new ApiProblemException(ProblemCodes.ChallengeInvalid);

        var now = clock.GetUtcNow();
        await using var scope = await scopes.PlatformAsync(ct);
        await using (var existing = new NpgsqlCommand("""
            select request_hash, expires_at from agent_pending_registration where id=@id
            """, scope.Connection, scope.Transaction))
        {
            existing.Parameters.AddWithValue("id", body.RegistrationRequestId);
            await using var reader = await existing.ExecuteReaderAsync(ct);
            if (await reader.ReadAsync(ct))
            {
                if (reader.GetString(0) != request.RawHash)
                    throw new ApiProblemException(ProblemCodes.IdempotencyConflict);
                var expires = reader.GetFieldValue<DateTimeOffset>(1);
                if (expires <= now) throw new ApiProblemException(ProblemCodes.NotFound);
                return Results.Json(new { requestId = body.RegistrationRequestId, expiresAt = expires },
                    ApiJson.Options, statusCode: StatusCodes.Status201Created);
            }
        }
        var nonceExpires = nonces.Check(body.Nonce, "enroll", null);
        if (nonceExpires is null) throw new ApiProblemException(ProblemCodes.ChallengeInvalid);
        if (!await AgentEnrollment.RedeemAsync(scope, body.Nonce, "enroll", null, nonceExpires.Value, now, ct))
            throw new ApiProblemException(ProblemCodes.ChallengeInvalid);
        await using (var count = new NpgsqlCommand("""
            select count(*) from agent_pending_registration where status in ('pending','approved') and expires_at>@now
            """, scope.Connection, scope.Transaction))
        {
            count.Parameters.AddWithValue("now", now);
            if ((long)(await count.ExecuteScalarAsync(ct) ?? 0L) >= MaxPending)
                throw new ApiProblemException(ProblemCodes.TemporarilyUnavailable);
        }
        await using (var insert = new NpgsqlCommand("""
            insert into agent_pending_registration
              (id,request_hash,installation_id,machine_fingerprint_hash,display_name,public_key_jwk,key_thumbprint,
               key_protection,platform,status,created_at,expires_at)
            values (@id,@hash,@installation,@fingerprint,@name,@jwk,@thumbprint,@protection,'windows','pending',@now,@expires)
            """, scope.Connection, scope.Transaction))
        {
            insert.Parameters.AddWithValue("id", body.RegistrationRequestId);
            insert.Parameters.AddWithValue("hash", request.RawHash);
            insert.Parameters.AddWithValue("installation", body.InstallationId);
            insert.Parameters.AddWithValue("fingerprint", AgentCrypto.Sha256Hex(body.MachineFingerprint));
            insert.Parameters.AddWithValue("name", body.DisplayName);
            insert.Parameters.AddWithValue("jwk", NpgsqlDbType.Jsonb, AgentCrypto.CanonicalJwk(body.PublicKey.X, body.PublicKey.Y));
            insert.Parameters.AddWithValue("thumbprint", thumbprint);
            insert.Parameters.AddWithValue("protection", body.KeyProtection);
            insert.Parameters.AddWithValue("now", now);
            insert.Parameters.AddWithValue("expires", now + Lifetime);
            try { await insert.ExecuteNonQueryAsync(ct); }
            catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
            { throw new ApiProblemException(ProblemCodes.IdempotencyConflict); }
        }
        await scope.CommitAsync(ct);
        return Results.Json(new { requestId = body.RegistrationRequestId, expiresAt = now + Lifetime },
            ApiJson.Options, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> List(DbScopes scopes, TimeProvider clock, Cursors cursors,
        string? cursor, string? limit, CancellationToken ct)
    {
        var size = OrganizationEndpoints.Limit(limit);
        var position = cursors.Read(cursor, "listPendingRegistrations", null, "");
        var rows = new List<object>();
        await using var scope = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("""
            select id,display_name,key_protection,created_at,expires_at
            from agent_pending_registration where status='pending' and expires_at>@now
                and (@at::timestamptz is null or (created_at,id) < (@at,@id))
            order by created_at desc,id desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("now", clock.GetUtcNow());
        command.Parameters.AddWithValue("take", size + 1);
        command.Parameters.AddWithValue("at", NpgsqlDbType.TimestampTz, position is null ? DBNull.Value
            : DateTimeOffset.Parse(position[0], System.Globalization.CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, position is null ? DBNull.Value : Guid.Parse(position[1]));
        await using var reader = await command.ExecuteReaderAsync(ct);
        string? next = null;
        var last = (At: DateTimeOffset.MinValue, Id: Guid.Empty);
        while (await reader.ReadAsync(ct))
        {
            if (rows.Count == size)
            {
                next = cursors.Create("listPendingRegistrations", null, "",
                    [last.At.ToString("O", System.Globalization.CultureInfo.InvariantCulture), last.Id.ToString()]);
                break;
            }
            last = (reader.GetFieldValue<DateTimeOffset>(3), reader.GetGuid(0));
            rows.Add(new { requestId = last.Id, displayName = reader.GetString(1),
                keyProtection = reader.GetString(2), createdAt = last.At, expiresAt = reader.GetFieldValue<DateTimeOffset>(4) });
        }
        return Results.Json(new Page<object>(rows, next), ApiJson.Options);
    }

    private static async Task<IResult> Approve(Guid organizationId, Guid requestId, HttpContext http,
        RequestBodies bodies, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<PendingApprovalBody>(http, "PendingApprovalRequest", AgentEnrollment.SmallLimit)).Value;
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        OrganizationEndpoints.RequireActive(organization);
        await using (var proof = new NpgsqlCommand("""
            select key_thumbprint from agent_pending_registration
            where id=@id and status='pending' and expires_at>@now for update
            """, scope.Connection, scope.Transaction))
        {
            proof.Parameters.AddWithValue("id", requestId);
            proof.Parameters.AddWithValue("now", now);
            var thumbprint = await proof.ExecuteScalarAsync(ct) as string
                ?? throw new ApiProblemException(ProblemCodes.NotFound);
            var expected = $"{requestId.ToString("N")[..8]}-{thumbprint[..16]}";
            if (!string.Equals(body.VerificationCode, expected, StringComparison.Ordinal))
                throw new ApiProblemException(ProblemCodes.ValidationFailed);
        }
        await using var command = new NpgsqlCommand("""
            update agent_pending_registration
            set status='approved',organization_id=@org,decided_at=@now,decided_by=@actor
            where id=@id and status='pending' and expires_at>@now
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("actor", actor.EntraUserId);
        command.Parameters.AddWithValue("id", requestId);
        if (await command.ExecuteNonQueryAsync(ct) != 1) throw new ApiProblemException(ProblemCodes.NotFound);
        AuditLog.Staff(scope, actor, "device.registration_approve", "agent_pending_registration",
            requestId.ToString("D"), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> Claim(Guid requestId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        AgentLimits limits, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        var claim = (await bodies.ReadAsync<PendingClaimBody>(http, "PendingClaimRequest", AgentEnrollment.SmallLimit)).Value;
        var now = clock.GetUtcNow();
        Guid? orgId = null;
        await using (var platform = await scopes.PlatformAsync(ct))
        await using (var lookup = new NpgsqlCommand("""
            select organization_id,installation_id,public_key_jwk::text,key_thumbprint
            from agent_pending_registration where id=@id and expires_at>@now
            """, platform.Connection, platform.Transaction))
        {
            lookup.Parameters.AddWithValue("id", requestId);
            lookup.Parameters.AddWithValue("now", now);
            await using var reader = await lookup.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new ApiProblemException(ProblemCodes.NotFound);
            if (!reader.IsDBNull(0)) orgId = reader.GetGuid(0);
            var installation = reader.GetGuid(1);
            var (publicX, publicY) = AgentCrypto.ParseJwk(reader.GetString(2));
            using var key = AgentCrypto.ImportPublicKey(publicX, publicY);
            if (key is null || !AgentCrypto.Verify(key, ClaimMessage(requestId, installation, reader.GetString(3)), claim.Signature))
                throw new ApiProblemException(ProblemCodes.ChallengeInvalid);
        }
        if (orgId is null) return Results.Json(new { status = "pending" }, ApiJson.Options,
            statusCode: StatusCodes.Status202Accepted);
        await using var scope = await scopes.OrganizationAsync(orgId.Value, ct);
        Guid installationId;
        string jwk, thumbprint, fingerprint, name, protection, status;
        Guid? existingDeviceId;
        await using (var lockRow = new NpgsqlCommand("""
            select installation_id,public_key_jwk::text,key_thumbprint,machine_fingerprint_hash,
                   display_name,key_protection,status,device_id
            from agent_pending_registration where id=@id and organization_id=@org and expires_at>@now for update
            """, scope.Connection, scope.Transaction))
        {
            lockRow.Parameters.AddWithValue("id", requestId);
            lockRow.Parameters.AddWithValue("org", orgId.Value);
            lockRow.Parameters.AddWithValue("now", now);
            await using var reader = await lockRow.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new ApiProblemException(ProblemCodes.NotFound);
            installationId = reader.GetGuid(0); jwk = reader.GetString(1); thumbprint = reader.GetString(2);
            fingerprint = reader.GetString(3); name = reader.GetString(4); protection = reader.GetString(5);
            status = reader.GetString(6); existingDeviceId = reader.IsDBNull(7) ? null : reader.GetGuid(7);
        }
        var (x, y) = AgentCrypto.ParseJwk(jwk);
        using var publicKey = AgentCrypto.ImportPublicKey(x, y);
        if (publicKey is null || !AgentCrypto.Verify(publicKey, ClaimMessage(requestId, installationId, thumbprint), claim.Signature))
            throw new ApiProblemException(ProblemCodes.ChallengeInvalid);
        if (status == "claimed" && existingDeviceId is { } claimed)
            return Results.Json(new { deviceId = claimed, status = "claimed" }, ApiJson.Options,
                statusCode: StatusCodes.Status201Created);
        if (status != "approved") throw new ApiProblemException(ProblemCodes.NotFound);
        var organization = await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct);
        if (organization?.Status != "active") throw new ApiProblemException(ProblemCodes.OrganizationInactive);
        var org = orgId.Value;
        if (await scope.Db.RevokedInstallations.AsNoTracking().AnyAsync(
                r => r.OrganizationId == org && r.InstallationId == installationId, ct))
            throw new ApiProblemException(ProblemCodes.DeviceRevoked);
        var existing = await scope.Db.Devices.FromSqlInterpolated(
            $"select * from device where organization_id={org} and installation_id={installationId} for update")
            .SingleOrDefaultAsync(ct);
        if (existing is not null && (existing.Status != "active" || existing.KeyThumbprint != thumbprint ||
                existing.MachineFingerprintHash != fingerprint || existing.Platform != "windows"))
            throw new ApiProblemException(ProblemCodes.IdentityConflict);
        var device = existing ?? new Device
        {
            OrganizationId = org, Id = Guid.CreateVersion7(), InstallationId = installationId,
            MachineFingerprintHash = fingerprint, DisplayName = name, PublicKeyJwk = jwk,
            KeyThumbprint = thumbprint, KeyProtection = protection, Platform = "windows", EnrolledAt = now,
        };
        if (existing is null)
        {
            scope.Db.Devices.Add(device);
            await DeviceSubjects.EnsureAsync(scope, device.Id, device.DisplayName, now, ct);
            AuditLog.Device(scope, device.Id, "device.enroll", "device", device.Id.ToString("D"), http.TraceIdentifier);
        }
        await using (var update = new NpgsqlCommand("""
            update agent_pending_registration set status='claimed',device_id=@device,claimed_at=@now where id=@id
            """, scope.Connection, scope.Transaction))
        {
            update.Parameters.AddWithValue("device", device.Id);
            update.Parameters.AddWithValue("now", now);
            update.Parameters.AddWithValue("id", requestId);
            await update.ExecuteNonQueryAsync(ct);
        }
        try { await scope.CommitAsync(ct); }
        catch (DbUpdateException error) when (error.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        { throw new ApiProblemException(ProblemCodes.IdentityConflict); }
        return Results.Json(new { deviceId = device.Id, status = "claimed" }, ApiJson.Options,
            statusCode: StatusCodes.Status201Created);
    }
}
