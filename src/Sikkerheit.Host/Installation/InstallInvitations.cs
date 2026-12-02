using System.Security.Cryptography;
using System.Text;
using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Installation;

public sealed record InvitationRow(Guid Id, string CampaignKey, string DisplayName, string Email, string? Phone,
    DateTimeOffset CreatedAt, DateTimeOffset? LinkIssuedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? RevokedAt,
    DateTimeOffset? OpenedAt, DateTimeOffset? DownloadedAt, int DownloadCount, DateTimeOffset? HelpRequestedAt,
    string? HelpReason, DateTimeOffset? InstalledAt, long? AteraAgentId, string? MachineName, string? MatchMethod)
{
    /// <summary>
    /// installed › revoked › draft › expired › help › downloaded › opened › sent. A draft has no link yet (the list
    /// loaded in advance); a computer that came after the link expired still counts as installed; help stays visible
    /// until the computer is there.
    /// </summary>
    public string State(DateTimeOffset now) =>
        InstalledAt is not null ? "installed"
        : RevokedAt is not null ? "revoked"
        : ExpiresAt is not { } expires ? "draft"
        : expires <= now ? "expired"
        : HelpRequestedAt is not null ? "help"
        : DownloadedAt is not null ? "downloaded"
        : OpenedAt is not null ? "opened"
        : "sent";
}

public sealed record CampaignAgentRow(long AteraAgentId, string MachineName, DateTimeOffset RegisteredAt);

/// <summary>Link tokens and the shared queries of install invitations (platform tables, no organization scope).</summary>
public static class InstallInvitations
{
    public const int TokenLength = 43;

    /// <summary>32 random bytes, base64url without padding: 43 characters, shown once to the technician.</summary>
    public static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool IsToken(string? token) =>
        token is { Length: TokenLength } && token.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_');

    public static string Hash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    /// <summary>
    /// Letters and digits that cannot be mistaken for each other when typed from an SMS (no 0/O, 1/I/L): 31 symbols, so
    /// eight of them are 31^8 ≈ 8.5·10^11 codes. Codes live as long as their link and wrong guesses are rate limited
    /// (InstallCodeLimits), because the installer behind them enrols computers into the Atera account.
    /// </summary>
    public const string CodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    public const int CodeLength = 8;

    public static string NewShortCode() =>
        new(Enumerable.Range(0, CodeLength).Select(_ => CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)]).ToArray());

    /// <summary>What an employee typed (any case, with or without the dash or spaces) as the canonical code, or null.</summary>
    public static string? NormalizeCode(string? typed)
    {
        if (typed is null || typed.Length > 20) return null;
        var code = new string(typed.Where(c => c is not ('-' or ' ')).Select(char.ToUpperInvariant).ToArray());
        return code.Length == CodeLength && code.All(CodeAlphabet.Contains) ? code : null;
    }

    public static string FormatCode(string code) => code[..4] + "-" + code[4..];

    public static string HashCode(string code) => Hash("short:" + code);

    internal const string Columns = """
        id,campaign_key,display_name,email,phone,created_at,link_issued_at,expires_at,revoked_at,opened_at,downloaded_at,
        download_count,help_requested_at,help_reason,installed_at,atera_agent_id,machine_name,match_method
        """;

    internal static InvitationRow Read(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4),
        r.GetFieldValue<DateTimeOffset>(5), Time(r, 6), Time(r, 7),
        Time(r, 8), Time(r, 9), Time(r, 10), r.GetInt32(11), Time(r, 12), r.IsDBNull(13) ? null : r.GetString(13),
        Time(r, 14), r.IsDBNull(15) ? null : r.GetInt64(15), r.IsDBNull(16) ? null : r.GetString(16),
        r.IsDBNull(17) ? null : r.GetString(17));

    private static DateTimeOffset? Time(NpgsqlDataReader r, int i) => r.IsDBNull(i) ? null : r.GetFieldValue<DateTimeOffset>(i);

    public static async Task<List<InvitationRow>> ListAsync(DbScope scope, string? campaignKey, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand($"""
            select {Columns} from install_invitation
            where (@campaign::text is null or campaign_key=@campaign) order by created_at, id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("campaign", (object?)campaignKey ?? DBNull.Value);
        var rows = new List<InvitationRow>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(Read(reader));
        return rows;
    }

    public static async Task<InvitationRow?> FindAsync(DbScope scope, string where, Action<NpgsqlParameterCollection> bind,
        CancellationToken ct, bool forUpdate = false)
    {
        await using var command = new NpgsqlCommand(
            $"select {Columns} from install_invitation where {where}{(forUpdate ? " for update" : "")}", scope.Connection, scope.Transaction);
        bind(command.Parameters);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Read(reader) : null;
    }

    public static async Task<List<CampaignAgentRow>> UnboundAgentsAsync(DbScope scope, string campaignKey, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select a.atera_agent_id,a.machine_name,a.registered_at from install_campaign_agent a
            where a.campaign_key=@campaign
              and not exists (select 1 from install_invitation i where i.atera_agent_id=a.atera_agent_id)
            order by a.registered_at, a.atera_agent_id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("campaign", campaignKey);
        var rows = new List<CampaignAgentRow>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) rows.Add(new CampaignAgentRow(reader.GetInt64(0), reader.GetString(1), reader.GetFieldValue<DateTimeOffset>(2)));
        return rows;
    }

    public static async Task MarkInstalledAsync(DbScope scope, Guid invitationId, CampaignAgentRow agent, string method,
        DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            update install_invitation set installed_at=@now, atera_agent_id=@agent, machine_name=@name, match_method=@method
            where id=@id and installed_at is null
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("agent", agent.AteraAgentId);
        command.Parameters.AddWithValue("name", agent.MachineName.Length > 200 ? agent.MachineName[..200] : agent.MachineName);
        command.Parameters.AddWithValue("method", method);
        command.Parameters.AddWithValue("id", invitationId);
        await command.ExecuteNonQueryAsync(ct);
    }
}

/// <summary>
/// Binds computers to invitations by time alone: the employee downloads the installer, Atera registers a new agent a
/// few minutes later. A computer binds only when exactly one downloaded invitation fits it and that invitation has no
/// other computer that fits; everything else waits for the technician. Pure, so it is tested without Atera.
/// </summary>
public static class InstallMatching
{
    public static readonly TimeSpan Before = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan After = TimeSpan.FromHours(24);

    public static IReadOnlyList<(Guid InvitationId, CampaignAgentRow Agent)> Match(
        IReadOnlyList<InvitationRow> invitations, IReadOnlyList<CampaignAgentRow> unboundAgents)
    {
        var pending = invitations.Where(i => i.InstalledAt is null && i.RevokedAt is null && i.DownloadedAt is not null).ToList();
        bool Fits(InvitationRow i, CampaignAgentRow a) =>
            a.RegisteredAt >= i.DownloadedAt!.Value - Before && a.RegisteredAt <= i.DownloadedAt.Value + After;
        var result = new List<(Guid, CampaignAgentRow)>();
        foreach (var agent in unboundAgents)
        {
            var invitationsForAgent = pending.Where(i => Fits(i, agent)).ToList();
            if (invitationsForAgent.Count != 1) continue;
            var invitation = invitationsForAgent[0];
            if (unboundAgents.Count(a => Fits(invitation, a)) != 1) continue;
            result.Add((invitation.Id, agent));
        }
        return result;
    }
}
