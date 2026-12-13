using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

internal sealed record CheckAttempts(int Attempts, int Failures, int ConsecutiveFailures, DateTimeOffset? LastCollectedAt,
    CheckTimeoutHistory? Timeout);

/// <summary>Seven days of attempts for a check that timed out. A scan is one attempt even on a PC with several volumes.</summary>
public sealed record CheckTimeoutHistory(string CheckId, int Attempts, int Timeouts, int Collected, int ConsecutiveTimeouts,
    DateTimeOffset LastAttemptAt, DateTimeOffset LastTimeoutAt, DateTimeOffset? LastCollectedAt, string Latest,
    string? LastTimeoutVersion, string? LastCollectedVersion)
{
    private sealed record Attempt(Guid Device, string Check, DateTimeOffset At, long Sequence, string? Version,
        bool TimedOut, bool Collected);

    internal static async Task<Dictionary<(Guid Device, string Check), CheckAttempts>> ReadAsync(DbScope scope, Guid[] devices,
        DateTimeOffset now, CancellationToken ct)
    {
        if (devices.Length == 0) return [];
        var since = now.AddDays(-7);
        var samples = from batch in CollectionSnapshots.ForHistory(scope, devices, since, now)
                      join o in scope.Db.Observations.AsNoTracking()
                          on new { batch.OrganizationId, Batch = (Guid?)batch.Id } equals new { o.OrganizationId, Batch = o.ScanBatchId }
                      where o.OrganizationId == scope.OrganizationId && o.Source == "agent" && o.ReceivedAt > since
                      select new { batch.DeviceId, batch.CompletedAt, batch.Sequence, batch.AgentVersion,
                          o.CheckId, o.ReasonCode, o.CollectionStatus };
        // Limit both the aggregation and the rows sent back to the service to affected checks on this page.
        var affected = samples.Where(s => s.CollectionStatus != "collected").Select(s => new { s.DeviceId, s.CheckId }).Distinct();
        // Filtered counts use one grouped query. Any/All on this join generate two correlated subqueries per attempt.
        var rows = await (from s in samples
                          join key in affected on new { s.DeviceId, s.CheckId } equals key
                          group s by new { s.DeviceId, s.CheckId, s.CompletedAt, s.Sequence, s.AgentVersion } into g
                          select new Attempt(g.Key.DeviceId, g.Key.CheckId, g.Key.CompletedAt, g.Key.Sequence, g.Key.AgentVersion,
                              g.Count(o => o.ReasonCode == "collector_timeout") > 0,
                              g.Count(o => o.CollectionStatus != "collected") == 0))
            .ToListAsync(ct);
        return rows.GroupBy(r => (r.Device, r.Check)).ToDictionary(g => g.Key, Summarize);
    }

    internal static Dictionary<Guid, CheckTimeoutHistory[]> TimeoutOnly(Dictionary<(Guid Device, string Check), CheckAttempts> attempts) =>
        attempts.Where(p => p.Value.Timeout is not null).GroupBy(p => p.Key.Device)
            .ToDictionary(g => g.Key, g => g.Select(p => p.Value.Timeout!)
                .OrderByDescending(h => h.Collected == 0).ThenBy(h => h.Latest == "collected")
                .ThenByDescending(h => h.ConsecutiveTimeouts).ThenByDescending(h => h.Timeouts)
                .ThenBy(h => h.CheckId, StringComparer.Ordinal).ToArray());

    private static CheckAttempts Summarize(IGrouping<(Guid Device, string Check), Attempt> check)
    {
        // A late upload of an older scan cannot clear a newer timeout.
        var ordered = check.OrderByDescending(r => r.At).ThenByDescending(r => r.Sequence).ToList();
        var last = ordered[0];
        var timeout = ordered.FirstOrDefault(r => r.TimedOut);
        var collected = ordered.FirstOrDefault(r => r.Collected);
        var failures = ordered.Count(r => !r.Collected);
        var history = timeout is null ? null : new CheckTimeoutHistory(check.Key.Check, ordered.Count, ordered.Count(r => r.TimedOut), ordered.Count - failures,
            ordered.TakeWhile(r => r.TimedOut).Count(), last.At, timeout.At, collected?.At,
            last.TimedOut ? "timeout" : last.Collected ? "collected" : "unavailable", timeout.Version, collected?.Version);
        return new(ordered.Count, failures, ordered.TakeWhile(r => !r.Collected).Count(), collected?.At, history);
    }
}
