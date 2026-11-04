using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed record DirectoryAccountDto(Guid Id, string Kind, string Domain, string Name, bool Enabled, DateTimeOffset? LastLogonAt,
    DateTimeOffset? CreatedAt, bool Privileged, bool Stale, string? OperatingSystem);

public sealed record DirectorySourceDto(Guid KeyId, string KeyLabel, string Domain, DateTimeOffset ObservedAt, bool Complete, int Users,
    int Computers);

public sealed record DirectoryAccountListDto(int InactiveDays, IReadOnlyList<DirectorySourceDto> Sources, IReadOnlyList<DirectoryAccountDto> Items);

/// <summary>
/// Active Directory accounts uploaded from a domain controller with the organization upload key (05 «Данные каталога AD»,
/// 04 «Данные каталога AD»). Names stay in the stored document and reach only technicians; the assessment gets kinds, states
/// and dates.
/// </summary>
public static class DirectoryUploads
{
    public const int MaxBodyBytes = 2097152;
    private const string Scheme = "BackupUpload ";
    private const int DefaultInactiveDays = 90;

    public static void Map(WebApplication app)
    {
        app.MapGroup("/api/v1/agent").MapPost("/directory-evidence", UploadAsync);
        app.MapGroup("/api/v1/organizations/{organizationId:guid}").MapGet("/directory-accounts", ListAsync).RequireStaff(StaffRoles.Work);
    }

    /// <summary>The upload: the same key checks as a backup document, then the last document of the key and domain wins.</summary>
    public static async Task<IResult> UploadAsync(HttpContext http, DbScopes scopes, ContractSchemas schemas, AgentLimits limits,
        TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        var header = http.Request.Headers.Authorization.ToString();
        if (!header.StartsWith(Scheme, StringComparison.Ordinal)) throw new ApiProblemException(ProblemCodes.UploadKeyInvalid);
        var owner = await BackupUploads.OwnerAsync(scopes, AgentCrypto.Sha256Hex(header[Scheme.Length..].Trim()), ct)
            ?? throw new ApiProblemException(ProblemCodes.UploadKeyInvalid);
        var (_, json) = await RequestBodies.ReadJsonAsync(http, MaxBodyBytes);
        var violations = schemas.ValidateComponent("DirectoryEvidenceDocument", json);
        if (violations.Count > 0)
        {
            throw new ApiProblemException(ProblemCodes.SchemaViolation, $"{violations[0].InstanceLocation} {violations[0].Message}".Trim());
        }
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(owner.OrganizationId, ct);
        var key = await BackupUploads.KeyAsync(scope, owner.KeyId, forUpdate: true, ct);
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
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "facts are newer than observedAt, observedAt is in the future or an id repeats");
        }
        await using (var write = new NpgsqlCommand("""
            insert into directory_evidence_upload(organization_id, key_id, domain, received_at, observed_at, users, computers, document)
            values (@org, @key, @domain, @now, @observed, @users, @computers, @document::jsonb)
            on conflict (organization_id, key_id, domain) do update
                set received_at = excluded.received_at, observed_at = excluded.observed_at, users = excluded.users,
                    computers = excluded.computers, document = excluded.document
                where directory_evidence_upload.observed_at <= excluded.observed_at
            """, scope.Connection, scope.Transaction))
        {
            write.Parameters.AddWithValue("org", owner.OrganizationId);
            write.Parameters.AddWithValue("key", owner.KeyId);
            write.Parameters.AddWithValue("domain", json.GetProperty("domain").GetString()!);
            write.Parameters.AddWithValue("now", now);
            write.Parameters.AddWithValue("observed", observed);
            write.Parameters.AddWithValue("users", json.GetProperty("users").GetArrayLength());
            write.Parameters.AddWithValue("computers", json.GetProperty("computers").GetArrayLength());
            write.Parameters.AddWithValue("document", json.GetRawText());
            await write.ExecuteNonQueryAsync(ct);
        }
        await using (var used = new NpgsqlCommand("update backup_upload_key set last_used_at = @now where organization_id = @org and id = @key",
                         scope.Connection, scope.Transaction))
        {
            used.Parameters.AddWithValue("now", now);
            used.Parameters.AddWithValue("org", owner.OrganizationId);
            used.Parameters.AddWithValue("key", owner.KeyId);
            await used.ExecuteNonQueryAsync(ct);
        }
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>Accounts with names for a technician; every read is audited (04 «Данные каталога AD»).</summary>
    public static async Task<IResult> ListAsync(Guid organizationId, HttpContext http, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        if (await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct) is null) throw new ApiProblemException(ProblemCodes.NotFound);
        var policy = await Policies.CurrentAsync(scope, ct);
        var inactiveDays = DefaultInactiveDays;
        if (policy is not null)
        {
            using var configuration = JsonDocument.Parse(policy.Configuration);
            if (configuration.RootElement.GetProperty("checks").TryGetProperty("SYS-011", out var check))
                inactiveDays = check.GetProperty("parameters").GetProperty("inactiveDays").GetInt32();
        }
        var now = clock.GetUtcNow();
        var sources = new List<DirectorySourceDto>();
        var items = new List<DirectoryAccountDto>();
        foreach (var (keyId, label, document) in await DocumentsAsync(scope, ct))
        {
            var domain = document.GetProperty("domain").GetString()!;
            sources.Add(new DirectorySourceDto(keyId, label, domain, document.GetProperty("observedAt").GetDateTimeOffset(),
                document.GetProperty("complete").GetBoolean(), document.GetProperty("users").GetArrayLength(),
                document.GetProperty("computers").GetArrayLength()));
            foreach (var (kind, rows) in new[] { ("user", "users"), ("computer", "computers") })
            {
                foreach (var row in document.GetProperty(rows).EnumerateArray())
                {
                    var account = Account(kind, row);
                    items.Add(new DirectoryAccountDto(row.GetProperty("id").GetGuid(), kind, domain, row.GetProperty("name").GetString()!,
                        account.Enabled, account.LastLogonAt, account.CreatedAt, account.Privileged,
                        DirectoryRules.Stale(account, inactiveDays, now),
                        kind == "computer" && row.GetProperty("operatingSystem").ValueKind == JsonValueKind.String
                            ? row.GetProperty("operatingSystem").GetString() : null));
                }
            }
        }
        AuditLog.Staff(scope, actor, "directory_accounts.read", "organization", organizationId.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(new DirectoryAccountListDto(inactiveDays, sources,
            items.OrderBy(i => i.Kind, StringComparer.Ordinal).ThenBy(i => i.Domain, StringComparer.Ordinal)
                .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList()), ApiJson.Options);
    }

    /// <summary>
    /// The SYS-011/SYS-012 facts from the last documents of the active keys, or null without one: kinds, states and dates
    /// only, never a name or an identifier. The source is as old as its oldest document and complete only when all are.
    /// </summary>
    public static async Task<JsonObject?> EvidenceAsync(DbScope scope, CancellationToken ct)
    {
        var documents = (await DocumentsAsync(scope, ct)).Select(d => d.Document).ToList();
        if (documents.Count == 0) return null;
        var accounts = new JsonArray();
        foreach (var document in documents)
        {
            foreach (var (kind, rows) in new[] { ("user", "users"), ("computer", "computers") })
            {
                foreach (var row in document.GetProperty(rows).EnumerateArray())
                {
                    var account = Account(kind, row);
                    accounts.Add(new JsonObject
                    {
                        ["kind"] = kind, ["enabled"] = account.Enabled,
                        ["lastLogonAt"] = account.LastLogonAt is { } logon ? UtcTimeConverter.Format(logon) : null,
                        ["createdAt"] = account.CreatedAt is { } created ? UtcTimeConverter.Format(created) : null,
                        ["privileged"] = account.Privileged,
                    });
                }
            }
        }
        return new JsonObject
        {
            ["observedAt"] = UtcTimeConverter.Format(documents.Min(d => d.GetProperty("observedAt").GetDateTimeOffset())),
            ["complete"] = documents.All(d => d.GetProperty("complete").GetBoolean()),
            ["domains"] = documents.Select(d => d.GetProperty("domain").GetString()).Distinct(StringComparer.Ordinal).Count(),
            ["accounts"] = accounts,
        };
    }

    private static DirectoryAccount Account(string kind, JsonElement row) => new(kind, row.GetProperty("enabled").GetBoolean(),
        Time(row, "lastLogonAt"), Time(row, "createdAt"), kind == "user" && row.GetProperty("privileged").GetBoolean());

    private static DateTimeOffset? Time(JsonElement row, string field) =>
        row.GetProperty(field).ValueKind == JsonValueKind.String ? row.GetProperty(field).GetDateTimeOffset() : null;

    /// <summary>The last documents of the active keys with their key labels, at most 20 (one per key and domain).</summary>
    private static async Task<List<(Guid KeyId, string Label, JsonElement Document)>> DocumentsAsync(DbScope scope, CancellationToken ct)
    {
        var documents = new List<(Guid, string, JsonElement)>();
        await using var read = new NpgsqlCommand("""
            select u.key_id, k.label, u.document::text from directory_evidence_upload u
            join backup_upload_key k on k.organization_id = u.organization_id and k.id = u.key_id
            where u.organization_id = @org and k.revoked_at is null order by u.domain, u.key_id limit 20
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

    private static bool Consistent(JsonElement json, DateTimeOffset observed)
    {
        var rows = json.GetProperty("users").EnumerateArray().Concat(json.GetProperty("computers").EnumerateArray()).ToArray();
        return rows.All(row => new[] { "lastLogonAt", "createdAt" }.All(field => row.GetProperty(field).ValueKind != JsonValueKind.String
                   || row.GetProperty(field).GetDateTimeOffset() <= observed))
               && rows.Select(r => r.GetProperty("id").GetGuid()).Distinct().Count() == rows.Length;
    }
}
