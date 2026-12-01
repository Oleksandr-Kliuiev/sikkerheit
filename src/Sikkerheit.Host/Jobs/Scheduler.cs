using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.Host.Jobs;

/// <summary>
/// Inserts periodic jobs every 5 minutes with a unique (type, organizationId, periodKey) — 02 «Фоновые задания»:
/// daily M365 collection at collectionHourLocal with up to 30 minutes of random delay, hourly freshness and review
/// sweeps, weekly report of the completed week on Monday 06:00 local time with catch-up of 4 weeks, daily retention at
/// 02:00 and hourly deletion of organizations past deletionDueAt. Repeats and several instances create each period once.
/// </summary>
public sealed class Scheduler(DbScopes scopes, TimeProvider clock, ILogger<Scheduler> logger,
    ExternalScheduleDispatcher externalSchedules, Organizations.StandardPolicy? standard = null) : BackgroundService
{
    public static readonly TimeSpan Tick = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                logger.LogError(error, "Scheduler tick failed");
            }
            await Task.Delay(Tick, clock, stoppingToken);
        }
    }

    public const int ReportCatchUpWeeks = 4;
    public const int ReportCatchUpMonths = 2;

    private sealed record OrganizationPlan(Guid Id, string Timezone, int CollectionHour, bool M365Active, DateTimeOffset CreatedAt,
        string Status, DateTimeOffset? DeletionDueAt, bool AteraCustomer = false);

    private DateTimeOffset _lastPlatformPurge = DateTimeOffset.MinValue;

    public async Task RunOnceAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var plans = new List<OrganizationPlan>();
        // The scheduler is in the closed list of components with the read-all scope (02 «Разделение клиентов»).
        await using (var all = await scopes.ReadAllAsync(ct))
        {
            // Organizations first: the revision and the connection of a listed organization were created with it.
            var organizations = await OrganizationDirectory.ListAsync(all, ct);
            var policies = await Policies.CurrentByOrganizationAsync(all, ct);
            var connections = await TenantConnections.StatesAsync(all, ct);
            plans.AddRange(organizations.Select(o => new OrganizationPlan(o.Id, o.Timezone,
                CollectionHour(policies.GetValueOrDefault(o.Id)), connections.GetValueOrDefault(o.Id)?.Status == "active",
                o.CreatedAt, o.Status, o.DeletionDueAt,
                policies.GetValueOrDefault(o.Id) is { } p && AteraCoverageJob.CustomerOf(p.Configuration) is not null)));
        }
        await using var platform = await scopes.PlatformAsync(ct);
        var hour = now.UtcDateTime.ToString("yyyy-MM-dd'T'HH", CultureInfo.InvariantCulture);
        foreach (var plan in plans)
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(plan.Timezone);
            var local = TimeZoneInfo.ConvertTime(now, zone);
            var localDate = local.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            // Inactive organizations run only export, retention and deletion (05 «Жизненный цикл организации»).
            if (plan.Status == "active")
            {
                if (plan.M365Active && local.Hour >= plan.CollectionHour)
                {
                    var jitter = TimeSpan.FromSeconds(RandomNumberGenerator.GetInt32(0, 30 * 60));
                    await JobQueue.EnqueueAsync(platform, "m365_collect", plan.Id, null, localDate, now + jitter, ct);
                    // SPF, DKIM and DMARC of the tenant's verified domains (SYS-009), once a day.
                    await JobQueue.EnqueueAsync(platform, "mail_domain_check", plan.Id, null, localDate, now + jitter, ct);
                }
                await JobQueue.EnqueueAsync(platform, "freshness_sweep", plan.Id, null, hour, now, ct);
                // SYS-004 from the customer's Atera agents, once an hour while the policy names the Atera customer.
                if (plan.AteraCustomer) await JobQueue.EnqueueAsync(platform, "atera_coverage", plan.Id, null, hour, now, ct);
                // A new ruleVersion recalculates the current projections once per organization (cause rule_change).
                await JobQueue.EnqueueAsync(platform, "recalculate_policy", plan.Id, "rule:" + RuleEngine.RuleVersion, null, now, ct);
                // A new version of the standard policy brings the organization's policy to it once (INV-353).
                if (standard is { Enabled: true })
                    await JobQueue.EnqueueAsync(platform, "recalculate_policy", plan.Id,
                        "standard:" + Organizations.StandardPolicy.Version.ToString(CultureInfo.InvariantCulture), null, now, ct);
                await JobQueue.EnqueueAsync(platform, "review_expiry", plan.Id, null, hour, now, ct);
                await JobQueue.EnqueueAsync(platform, "scan_request_expiry", plan.Id, null, hour, now, ct);
                await JobQueue.EnqueueAsync(platform, "agent_health_check", plan.Id, null, localDate, now, ct);
                if (local.Hour >= 4)
                {
                    // SYS-002 and SYS-003 follow the calendar: once a day at 04:00 local time (02 «Фоновые задания»).
                    await JobQueue.EnqueueAsync(platform, "patch_level_sweep", plan.Id, null, localDate, now, ct);
                }
                foreach (var week in DueReportWeeks(zone, now, plan.CreatedAt))
                {
                    await JobQueue.EnqueueAsync(platform, "weekly_report", plan.Id, null, week, now, ct);
                }
                foreach (var month in DueReportMonths(zone, now, plan.CreatedAt))
                {
                    await JobQueue.EnqueueAsync(platform, "monthly_report", plan.Id, null, month, now, ct);
                }
            }
            if (local.Hour >= 2)
            {
                await JobQueue.EnqueueAsync(platform, "retention_purge", plan.Id, null, localDate, now, ct);
            }
            if (plan.Status == "deletion_scheduled" && plan.DeletionDueAt <= now)
            {
                await JobQueue.EnqueueAsync(platform, "organization_delete", plan.Id, null, hour, now, ct);
            }
        }
        // Months of the release catalog that were just verified are swept in every active organization at the next tick.
        foreach (var (month, verifiedAt) in await ReleaseCatalogStore.RecentlyVerifiedAsync(platform, now, ct))
        {
            foreach (var plan in plans.Where(p => p.Status == "active"))
            {
                // The key carries the minute of the verification: a month verified again with new entries is swept again.
                await JobQueue.EnqueueAsync(platform, "patch_level_sweep", plan.Id, null,
                    month + "@" + verifiedAt.UtcDateTime.ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture), now, ct);
            }
        }
        // The Windows release catalog fills itself (owner decision 2026-12-01): a released month not in effect yet is imported
        // from Microsoft once a day until it is.
        var today = now.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        foreach (var month in await ReleaseCatalogStore.MissingReleasedMonthsAsync(platform, now, ct))
            await JobQueue.EnqueueAsync(platform, "release_import", null, month + "@" + today, null, now, ct);
        await JobQueue.EnqueueAsync(platform, "release_catalog_check", null, null, now.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), now, ct);
        if (now - _lastPlatformPurge >= TimeSpan.FromHours(1))
        {
            await PurgePlatformAsync(platform, now, ct);
            _lastPlatformPurge = now;
        }
        await platform.CommitAsync(ct);
        await externalSchedules.RunOnceAsync(plans.Where(p => p.Status == "active").Select(p => p.Id), ct);
    }

    /// <summary>m365.collectionHourLocal of the newest revision; 3 without a revision or a value.</summary>
    private static int CollectionHour(PolicyRevision? policy)
    {
        if (policy is null)
        {
            return 3;
        }
        using var configuration = JsonDocument.Parse(policy.Configuration);
        return configuration.RootElement.TryGetProperty("m365", out var m365) && m365.ValueKind == JsonValueKind.Object
               && m365.TryGetProperty("collectionHourLocal", out var hour) && hour.ValueKind != JsonValueKind.Null
            ? hour.GetInt32()
            : 3;
    }

    /// <summary>
    /// Platform rows past their terms (04 «Сроки хранения»): jobs and tombstones here, sessions and sign-in attempts in
    /// Access.
    /// </summary>
    private static async Task PurgePlatformAsync(DbScope platform, DateTimeOffset now, CancellationToken ct)
    {
        await using (var command = new NpgsqlCommand("""
            delete from job where (state = 'succeeded' and completed_at < @now - interval '30 days')
                               or (state = 'failed' and completed_at < @now - interval '90 days');
            delete from organization_tombstone where deleted_at < @now - interval '365 days';
            """, platform.Connection, platform.Transaction))
        {
            command.Parameters.AddWithValue("now", now);
            await command.ExecuteNonQueryAsync(ct);
        }
        await StaffSessions.PurgeExpiredAsync(platform, now, ct);
        await AgentData.PurgePlatformAsync(platform, now, ct);
    }

    /// <summary>
    /// Completed weeks whose report is due: the previous week from Monday 06:00 local time and up to 3 earlier ones
    /// (catch-up of 4 weeks), never a week that ended before the organization was created.
    /// </summary>
    public static IEnumerable<string> DueReportWeeks(TimeZoneInfo zone, DateTimeOffset now, DateTimeOffset createdAt)
    {
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var (year, week) = ReportPeriod.Previous(ISOWeek.GetYear(local.DateTime), ISOWeek.GetWeekOfYear(local.DateTime));
        if (local.DayOfWeek == DayOfWeek.Monday && local.Hour < 6)
        {
            (year, week) = ReportPeriod.Previous(year, week);
        }
        for (var i = 0; i < ReportCatchUpWeeks; i++)
        {
            if (ReportPeriod.Week(zone, year, week).End <= createdAt)
            {
                yield break;
            }
            yield return ReportPeriod.Key(year, week);
            (year, week) = ReportPeriod.Previous(year, week);
        }
    }

    /// <summary>
    /// Completed calendar months whose report is due: the previous month from the 1st at 06:00 local time and the one
    /// before it (catch-up of 2 months), never a month that ended before the organization was created.
    /// </summary>
    public static IEnumerable<string> DueReportMonths(TimeZoneInfo zone, DateTimeOffset now, DateTimeOffset createdAt)
    {
        var local = TimeZoneInfo.ConvertTime(now, zone);
        var first = new DateTime(local.Year, local.Month, 1).AddMonths(local.Day == 1 && local.Hour < 6 ? -2 : -1);
        for (var i = 0; i < ReportCatchUpMonths; i++, first = first.AddMonths(-1))
        {
            if (ReportPeriod.Month(zone, first.Year, first.Month).End <= createdAt)
            {
                yield break;
            }
            yield return ReportPeriod.MonthKey(first.Year, first.Month);
        }
    }
}
