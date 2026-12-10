using System.Collections.Concurrent;
using Npgsql;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Installation;

/// <summary>When each campaign was last read from Atera and the error code of that read, for the portal.</summary>
public sealed class InstallCheckStatus
{
    public sealed record Check(DateTimeOffset At, string? Error);
    private readonly ConcurrentDictionary<string, Check> _checks = new(StringComparer.Ordinal);
    public Check? Get(string key) => _checks.TryGetValue(key, out var check) ? check : null;
    public void Set(string key, Check check) => _checks[key] = check;
}

/// <summary>
/// Reads the Atera agents of a campaign's customer while an invitation waits for its computer (downloaded, not
/// installed, within a day), and otherwise every 15 minutes while the campaign has a live link, so new computers show
/// in the portal. Agents that registered after the campaign's first invitation are kept as candidates; unambiguous
/// ones are bound (InstallMatching). Read-only towards Atera: the same Bearer key and client as the inventory import.
/// </summary>
public sealed class InstallInvitationWorker(DbScopes scopes, InstallCampaigns campaigns, AteraInventoryClient atera,
    InstallInvitationOptions options, InstallCheckStatus status, TimeProvider clock, ILogger<InstallInvitationWorker> logger)
    : BackgroundService
{
    private static readonly TimeSpan IdleInterval = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                logger.LogWarning("Install invitation tick failed ({ErrorType})", error.GetType().Name);
            }
            await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(options.CheckSeconds, 30, 3600)), clock, stoppingToken);
        }
    }

    /// <summary>One pass over the campaigns; returns how many invitations were bound to a computer.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        var bound = 0;
        var now = clock.GetUtcNow();
        foreach (var campaign in campaigns.List())
        {
            List<InvitationRow> invitations;
            await using (var read = await scopes.PlatformAsync(ct))
                invitations = await InstallInvitations.ListAsync(read, campaign.Key, ct);
            if (invitations.Count == 0) continue;
            var waiting = invitations.Any(i => i.InstalledAt is null && i.RevokedAt is null && i.DownloadedAt is { } d && d > now - InstallMatching.After);
            var live = invitations.Any(i => i.InstalledAt is null && i.RevokedAt is null && i.ExpiresAt is { } e && e > now);
            var last = status.Get(campaign.Key)?.At;
            if (!waiting && !(live && (last is null || now - last >= IdleInterval))) continue;

            IReadOnlyList<(long AgentId, string MachineName, DateTimeOffset RegisteredAt)> agents;
            try
            {
                var (list, complete) = await atera.ListCustomerRegistrationsAsync(campaign.AteraCustomerId, ct);
                if (!complete) throw new AteraInventoryException("agent_list_incomplete");
                agents = list;
            }
            catch (AteraInventoryException error)
            {
                status.Set(campaign.Key, new InstallCheckStatus.Check(now, error.Code));
                logger.LogWarning("Install campaign {Key}: Atera read failed ({Code})", campaign.Key, error.Code);
                continue;
            }
            catch (HttpRequestException)
            {
                status.Set(campaign.Key, new InstallCheckStatus.Check(now, "atera_unreachable"));
                continue;
            }

            var start = invitations.Min(i => i.CreatedAt) - InstallMatching.Before;
            await using var scope = await scopes.PlatformAsync(ct);
            foreach (var agent in agents.Where(a => a.RegisteredAt >= start))
            {
                await using var upsert = new NpgsqlCommand("""
                    insert into install_campaign_agent (campaign_key,atera_agent_id,machine_name,registered_at,first_seen_at)
                    values (@campaign,@agent,@name,@registered,@now)
                    on conflict (campaign_key,atera_agent_id) do update set machine_name=excluded.machine_name
                    """, scope.Connection, scope.Transaction);
                upsert.Parameters.AddWithValue("campaign", campaign.Key);
                upsert.Parameters.AddWithValue("agent", agent.AgentId);
                upsert.Parameters.AddWithValue("name", agent.MachineName.Length > 200 ? agent.MachineName[..200] : agent.MachineName);
                upsert.Parameters.AddWithValue("registered", agent.RegisteredAt);
                upsert.Parameters.AddWithValue("now", now);
                await upsert.ExecuteNonQueryAsync(ct);
            }
            var current = await InstallInvitations.ListAsync(scope, campaign.Key, ct);
            var unbound = await InstallInvitations.UnboundAgentsAsync(scope, campaign.Key, ct);
            foreach (var (invitationId, agent) in InstallMatching.Match(current, unbound))
            {
                await InstallInvitations.MarkInstalledAsync(scope, invitationId, agent, "automatic", now, ct);
                bound++;
            }
            await scope.CommitAsync(ct);
            status.Set(campaign.Key, new InstallCheckStatus.Check(now, null));
        }
        return bound;
    }
}
