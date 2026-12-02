using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Installation;

/// <summary>
/// Portal side of install invitations: the technician lists the campaigns, adds an employee (the link token comes
/// back once), issues a new link, revokes, binds a computer by hand or deletes the invitation with its personal data.
/// The portal sends nothing itself: the technician mails the link from their own mailbox (owner decision 2026-12-02).
/// </summary>
public static partial class InstallInvitationEndpoints
{
    [GeneratedRegex(@"^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$")]
    private static partial Regex EmailPattern();

    [GeneratedRegex(@"^\+?[0-9][0-9 ()-]{3,38}$")]
    private static partial Regex PhonePattern();

    public static void Map(IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/installation");
        group.MapGet("", List).RequireStaff(StaffRoles.All);
        group.MapPost("/{campaignKey}/invitations", Create).RequireStaff(StaffRoles.Work);
        group.MapPost("/invitations/{id:guid}/link", NewLink).RequireStaff(StaffRoles.Work);
        group.MapPost("/invitations/{id:guid}/revoke", Revoke).RequireStaff(StaffRoles.Work);
        group.MapPost("/invitations/{id:guid}/bind", Bind).RequireStaff(StaffRoles.Work);
        group.MapDelete("/invitations/{id:guid}", Delete).RequireStaff(StaffRoles.Work);
    }

    internal static object View(InvitationRow i, DateTimeOffset now) => new
    {
        id = i.Id, campaignKey = i.CampaignKey, displayName = i.DisplayName, email = i.Email, phone = i.Phone,
        state = i.State(now), createdAt = i.CreatedAt, linkIssuedAt = i.LinkIssuedAt, expiresAt = i.ExpiresAt,
        revokedAt = i.RevokedAt, openedAt = i.OpenedAt, downloadedAt = i.DownloadedAt, downloadCount = i.DownloadCount,
        helpRequestedAt = i.HelpRequestedAt, helpReason = i.HelpReason, installedAt = i.InstalledAt,
        ateraAgentId = i.AteraAgentId, machineName = i.MachineName, matchMethod = i.MatchMethod,
    };

    private static async Task<IResult> List(InstallCampaigns campaigns, InstallCheckStatus status, AteraInventoryOptions atera,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var known = campaigns.List();
        await using var scope = await scopes.PlatformAsync(ct);
        var invitations = await InstallInvitations.ListAsync(scope, null, ct);
        var items = new List<object>();
        foreach (var campaign in known)
        {
            var agents = await InstallInvitations.UnboundAgentsAsync(scope, campaign.Key, ct);
            var check = status.Get(campaign.Key);
            items.Add(new
            {
                key = campaign.Key, name = campaign.Name, ateraCustomerId = campaign.AteraCustomerId,
                ateraFolderName = campaign.AteraFolderName, linkDays = campaign.LinkDays, installerFileName = campaign.InstallerFileName,
                checkedAt = check?.At, checkError = check?.Error,
                invitations = invitations.Where(i => i.CampaignKey == campaign.Key).Select(i => View(i, now)).ToList(),
                unmatchedAgents = agents.Select(a => new { ateraAgentId = a.AteraAgentId, machineName = a.MachineName, registeredAt = a.RegisteredAt }).ToList(),
            });
        }
        return Results.Json(new { ateraConnected = !string.IsNullOrWhiteSpace(atera.ApiKeyFile), campaigns = items }, ApiJson.Options);
    }

    private static async Task<IResult> Create(string campaignKey, HttpContext http, InstallCampaigns campaigns, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var campaign = campaigns.Find(campaignKey) ?? throw new ApiProblemException(ProblemCodes.NotFound);
        var (_, json) = await RequestBodies.ReadJsonAsync(http, 4096);
        if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Any(p => p.Name is not ("displayName" or "email" or "phone" or "draft")))
            throw new ApiProblemException(ProblemCodes.ValidationFailed);
        // A draft («Ikke sendt») has no link yet: the list is loaded in advance and each link starts when it is sent.
        var draft = json.TryGetProperty("draft", out var flag) && (flag.ValueKind == JsonValueKind.True ? true
            : flag.ValueKind == JsonValueKind.False ? false : throw new ApiProblemException(ProblemCodes.ValidationFailed, "draft"));
        var name = Field(json, "displayName", 200) ?? throw new ApiProblemException(ProblemCodes.ValidationFailed, "displayName");
        var email = Field(json, "email", 320) is { } e && EmailPattern().IsMatch(e) ? e
            : throw new ApiProblemException(ProblemCodes.ValidationFailed, "email");
        var phone = Field(json, "phone", 40);
        if (phone is not null && !PhonePattern().IsMatch(phone)) throw new ApiProblemException(ProblemCodes.ValidationFailed, "phone");

        var now = clock.GetUtcNow();
        var token = draft ? null : InstallInvitations.NewToken();
        var shortCode = draft ? null : InstallInvitations.NewShortCode();
        var id = Guid.NewGuid();
        await using var scope = await scopes.PlatformAsync(ct);
        await using (var insert = new NpgsqlCommand("""
            insert into install_invitation (id,campaign_key,display_name,email,phone,token_hash,short_code_hash,created_at,created_by,link_issued_at,expires_at)
            values (@id,@campaign,@name,@email,@phone,@hash,@code,@now,@by,@issued,@expires)
            """, scope.Connection, scope.Transaction))
        {
            insert.Parameters.AddWithValue("id", id);
            insert.Parameters.AddWithValue("campaign", campaign.Key);
            insert.Parameters.AddWithValue("name", name);
            insert.Parameters.AddWithValue("email", email);
            insert.Parameters.AddWithValue("phone", (object?)phone ?? DBNull.Value);
            insert.Parameters.AddWithValue("hash", token is null ? DBNull.Value : InstallInvitations.Hash(token));
            insert.Parameters.AddWithValue("code", shortCode is null ? DBNull.Value : InstallInvitations.HashCode(shortCode));
            insert.Parameters.AddWithValue("now", now);
            insert.Parameters.AddWithValue("issued", token is null ? DBNull.Value : now);
            insert.Parameters.AddWithValue("by", Actor.From(http.User).EntraUserId);
            insert.Parameters.AddWithValue("expires", token is null ? DBNull.Value : now.AddDays(campaign.LinkDays));
            await insert.ExecuteNonQueryAsync(ct);
        }
        var row = await InstallInvitations.FindAsync(scope, "id=@id", p => p.AddWithValue("id", id), ct)
            ?? throw new ApiProblemException(ProblemCodes.NotFound);
        await scope.CommitAsync(ct);
        return Results.Json(new { invitation = View(row, now), token, shortCode = shortCode is null ? null : InstallInvitations.FormatCode(shortCode) },
            ApiJson.Options, statusCode: StatusCodes.Status201Created);
    }

    /// <summary>
    /// The first link of a draft, or a new token that replaces the old one (the old link stops working); the validity
    /// starts again and a revoke is undone.
    /// </summary>
    private static async Task<IResult> NewLink(Guid id, InstallCampaigns campaigns, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        await using var scope = await scopes.PlatformAsync(ct);
        var row = await InstallInvitations.FindAsync(scope, "id=@id", p => p.AddWithValue("id", id), ct, forUpdate: true)
            ?? throw new ApiProblemException(ProblemCodes.NotFound);
        var campaign = campaigns.Find(row.CampaignKey) ?? throw new ApiProblemException(ProblemCodes.NotFound);
        if (row.InstalledAt is not null) throw new ApiProblemException(ProblemCodes.ValidationFailed, "installed");
        var token = InstallInvitations.NewToken();
        var shortCode = InstallInvitations.NewShortCode();
        await using (var update = new NpgsqlCommand("""
            update install_invitation set token_hash=@hash, short_code_hash=@code, link_issued_at=@now, expires_at=@expires, revoked_at=null
            where id=@id
            """, scope.Connection, scope.Transaction))
        {
            update.Parameters.AddWithValue("hash", InstallInvitations.Hash(token));
            update.Parameters.AddWithValue("code", InstallInvitations.HashCode(shortCode));
            update.Parameters.AddWithValue("now", now);
            update.Parameters.AddWithValue("expires", now.AddDays(campaign.LinkDays));
            update.Parameters.AddWithValue("id", id);
            await update.ExecuteNonQueryAsync(ct);
        }
        row = await InstallInvitations.FindAsync(scope, "id=@id", p => p.AddWithValue("id", id), ct) ?? row;
        await scope.CommitAsync(ct);
        return Results.Json(new { invitation = View(row, now), token, shortCode = InstallInvitations.FormatCode(shortCode) }, ApiJson.Options);
    }

    private static async Task<IResult> Revoke(Guid id, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await scopes.PlatformAsync(ct);
        await using var update = new NpgsqlCommand(
            "update install_invitation set revoked_at=coalesce(revoked_at,@now) where id=@id", scope.Connection, scope.Transaction);
        update.Parameters.AddWithValue("now", clock.GetUtcNow());
        update.Parameters.AddWithValue("id", id);
        if (await update.ExecuteNonQueryAsync(ct) == 0) throw new ApiProblemException(ProblemCodes.NotFound);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> Delete(Guid id, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.PlatformAsync(ct);
        await using var delete = new NpgsqlCommand("delete from install_invitation where id=@id", scope.Connection, scope.Transaction);
        delete.Parameters.AddWithValue("id", id);
        if (await delete.ExecuteNonQueryAsync(ct) == 0) throw new ApiProblemException(ProblemCodes.NotFound);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>The technician binds one of the campaign's unbound computers to an invitation that has none.</summary>
    private static async Task<IResult> Bind(Guid id, HttpContext http, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var (_, json) = await RequestBodies.ReadJsonAsync(http, 1024);
        if (json.ValueKind != JsonValueKind.Object || !json.TryGetProperty("ateraAgentId", out var value)
            || !value.TryGetInt64(out var agentId) || agentId <= 0 || json.EnumerateObject().Count() != 1)
            throw new ApiProblemException(ProblemCodes.ValidationFailed);
        await using var scope = await scopes.PlatformAsync(ct);
        var row = await InstallInvitations.FindAsync(scope, "id=@id", p => p.AddWithValue("id", id), ct, forUpdate: true)
            ?? throw new ApiProblemException(ProblemCodes.NotFound);
        if (row.InstalledAt is not null) throw new ApiProblemException(ProblemCodes.ValidationFailed, "installed");
        var agent = (await InstallInvitations.UnboundAgentsAsync(scope, row.CampaignKey, ct)).FirstOrDefault(a => a.AteraAgentId == agentId)
            ?? throw new ApiProblemException(ProblemCodes.ValidationFailed, "agent");
        await InstallInvitations.MarkInstalledAsync(scope, id, agent, "manual", clock.GetUtcNow(), ct);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }

    private static string? Field(JsonElement json, string name, int max)
    {
        if (!json.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String) throw new ApiProblemException(ProblemCodes.ValidationFailed, name);
        var text = value.GetString()!.Trim();
        if (text.Length == 0) return null;
        if (text.Length > max || text.Any(c => char.IsControl(c) || c is '\u200b' or '\u200e' or '\u200f' or '\ufeff'
            or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069'))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, name);
        return text;
    }
}
