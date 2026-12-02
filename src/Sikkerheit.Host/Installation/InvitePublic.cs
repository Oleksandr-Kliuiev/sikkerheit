using System.Text.Json;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Installation;

/// <summary>
/// The employee's side, without sign-in: the personal link /i/{token} shows the page, /fil streams the customer's
/// signed Atera installer, /status tells the page when the computer has reached Atera, /hjelp records a request for
/// help. The token is the only credential: 32 random bytes, stored as SHA-256, valid for the campaign's days, and
/// every request counts against the anonymous rate limits. Nothing here reveals another invitation or the customer
/// list; an unknown, revoked or malformed token gets the same page.
/// </summary>
public static class InvitePublic
{
    public const string PagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        + "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/i/assets/invite.css", (HttpContext http) => Asset(http, InvitePage.Css, "text/css; charset=utf-8"));
        app.MapGet("/i/assets/invite.js", (HttpContext http) => Asset(http, InvitePage.Script, "text/javascript; charset=utf-8"));
        app.MapGet("/i/assets/vardahei-logo.png", (HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "public, max-age=86400";
            return Results.Bytes(Logo.Value, "image/png");
        });
        app.MapGet("/i/{token}", Page);
        app.MapGet("/i/{token}/status", Status);
        app.MapGet("/i/{token}/fil", Download);
        app.MapPost("/i/{token}/hjelp", Help);
    }

    private static readonly Lazy<byte[]> Logo = new(() =>
    {
        using var stream = typeof(InvitePublic).Assembly.GetManifestResourceStream("Sikkerheit.Host.Installation.vardahei-logo.png")
            ?? throw new InvalidOperationException("Embedded Vardahei logo is missing");
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    });

    private static IResult Asset(HttpContext http, string body, string type)
    {
        http.Response.Headers.CacheControl = "public, max-age=3600";
        return Results.Text(body, type);
    }

    private static void Private(HttpContext http)
    {
        var headers = http.Response.Headers;
        headers.ContentSecurityPolicy = PagePolicy;
        headers["Referrer-Policy"] = "no-referrer";
        headers.CacheControl = "private, no-store";
        headers["X-Robots-Tag"] = "noindex, nofollow";
    }

    private static async Task<(InvitationRow? Row, InstallCampaign? Campaign)> FindAsync(DbScope scope, string token,
        InstallCampaigns campaigns, CancellationToken ct, bool forUpdate = false)
    {
        if (!InstallInvitations.IsToken(token)) return (null, null);
        var row = await InstallInvitations.FindAsync(scope, "token_hash=@hash",
            p => p.AddWithValue("hash", InstallInvitations.Hash(token)), ct, forUpdate);
        if (row is null || row.RevokedAt is not null) return (null, null);
        var campaign = campaigns.Find(row.CampaignKey);
        return campaign is null ? (null, null) : (row, campaign);
    }

    private static async Task<IResult> Page(string token, HttpContext http, AgentLimits limits, InstallCampaigns campaigns,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        Private(http);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.PlatformAsync(ct);
        var (row, campaign) = await FindAsync(scope, token, campaigns, ct);
        if (row is null || campaign is null)
            return Results.Content(InvitePage.Invalid(), "text/html; charset=utf-8", statusCode: StatusCodes.Status404NotFound);
        if (row.InstalledAt is null && row.ExpiresAt is { } expires && expires <= now)
            return Results.Content(InvitePage.Expired(row, campaign), "text/html; charset=utf-8", statusCode: StatusCodes.Status410Gone);
        if (row.OpenedAt is null)
        {
            await using var opened = new NpgsqlCommand("update install_invitation set opened_at=@now where id=@id and opened_at is null",
                scope.Connection, scope.Transaction);
            opened.Parameters.AddWithValue("now", now);
            opened.Parameters.AddWithValue("id", row.Id);
            await opened.ExecuteNonQueryAsync(ct);
            await scope.CommitAsync(ct);
        }
        return Results.Content(InvitePage.Active(token, row, campaign, now), "text/html; charset=utf-8");
    }

    private static async Task<IResult> Status(string token, HttpContext http, AgentLimits limits, InstallCampaigns campaigns,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        Private(http);
        await using var scope = await scopes.PlatformAsync(ct);
        var (row, _) = await FindAsync(scope, token, campaigns, ct);
        if (row is null) throw new ApiProblemException(ProblemCodes.NotFound);
        var state = row.InstalledAt is not null ? "installed" : row.HelpRequestedAt is not null ? "help"
            : row.DownloadedAt is not null ? "downloaded" : "waiting";
        return Results.Json(new { state, machineName = row.InstalledAt is null ? null : row.MachineName,
            installedAt = row.InstalledAt }, ApiJson.Options);
    }

    private static async Task<IResult> Download(string token, HttpContext http, AgentLimits limits, InstallCampaigns campaigns,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        Private(http);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.PlatformAsync(ct);
        var (row, campaign) = await FindAsync(scope, token, campaigns, ct, forUpdate: true);
        if (row is null || campaign is null || (row.InstalledAt is null && !(row.ExpiresAt > now)))
            return Results.Content(InvitePage.Invalid(), "text/html; charset=utf-8", statusCode: StatusCodes.Status404NotFound);
        FileStream file;
        try { file = new FileStream(campaign.InstallerPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new ApiProblemException(ProblemCodes.TemporarilyUnavailable);
        }
        await using (var update = new NpgsqlCommand("""
            update install_invitation set downloaded_at=coalesce(downloaded_at,@now), download_count=download_count+1 where id=@id
            """, scope.Connection, scope.Transaction))
        {
            update.Parameters.AddWithValue("now", now);
            update.Parameters.AddWithValue("id", row.Id);
            await update.ExecuteNonQueryAsync(ct);
        }
        await scope.CommitAsync(ct);
        http.Response.Headers.XContentTypeOptions = "nosniff";
        return Results.File(file, "application/x-msi", campaign.InstallerFileName);
    }

    private static async Task<IResult> Help(string token, HttpContext http, AgentLimits limits, InstallCampaigns campaigns,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        limits.HitAnonymous(http);
        Private(http);
        var (_, json) = await RequestBodies.ReadJsonAsync(http, 256);
        var reason = json.ValueKind == JsonValueKind.Object && json.TryGetProperty("reason", out var value)
            && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        if (reason is not ("admin_password" or "other")) throw new ApiProblemException(ProblemCodes.ValidationFailed);
        await using var scope = await scopes.PlatformAsync(ct);
        var (row, _) = await FindAsync(scope, token, campaigns, ct, forUpdate: true);
        if (row is null || row.InstalledAt is not null) throw new ApiProblemException(ProblemCodes.NotFound);
        await using var update = new NpgsqlCommand(
            "update install_invitation set help_requested_at=@now, help_reason=@reason where id=@id", scope.Connection, scope.Transaction);
        update.Parameters.AddWithValue("now", clock.GetUtcNow());
        update.Parameters.AddWithValue("reason", reason);
        update.Parameters.AddWithValue("id", row.Id);
        await update.ExecuteNonQueryAsync(ct);
        await scope.CommitAsync(ct);
        return Results.NoContent();
    }
}
