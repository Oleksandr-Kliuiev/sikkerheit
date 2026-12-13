using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

public sealed record CollectionFailure(string CheckId, string[] Reasons, int Attempts, int Failures,
    int ConsecutiveFailures, DateTimeOffset? LastCollectedAt);

/// <summary>Evidence from the projected scan and the latest advertised support are two separate points in time.</summary>
public sealed record ScanCoverage(DateTimeOffset CompletedAt, string? AgentVersion, int PolicyVersion, int Expected,
    int Reported, string[] MissingChecks, bool MatchesRequest, CollectionFailure[] Errors,
    int CurrentPolicyVersion, string[]? UnsupportedChecks, DateTimeOffset? CapabilitiesAt)
{
    internal static async Task<Dictionary<Guid, ScanCoverage>> ReadAsync(DbScope scope, Device[] devices,
        Dictionary<(Guid Device, string Check), CheckAttempts> attempts, CancellationToken ct)
    {
        var byId = devices.Where(d => d.ProjectionSequence.HasValue).ToDictionary(d => d.Id);
        if (byId.Count == 0) return [];
        var batches = await CollectionSnapshots.ForProjection(scope, byId.Keys.ToArray())
            .Select(b => new { b.Id, b.DeviceId, b.Sequence, b.AgentVersion, b.PolicyVersion, b.CompletedAt })
            .ToListAsync(ct);
        if (batches.Count == 0) return [];
        var ids = batches.Select(b => b.Id).ToArray();
        var observations = await scope.Db.Observations.AsNoTracking()
            .Where(o => o.OrganizationId == scope.OrganizationId && o.Source == "agent"
                && o.ScanBatchId.HasValue && ids.Contains(o.ScanBatchId.Value))
            .Select(o => new { Batch = o.ScanBatchId!.Value, o.CheckId, o.CollectionStatus, o.ReasonCode })
            .Distinct().ToListAsync(ct);
        var byBatch = observations.ToLookup(o => o.Batch);
        var policies = await Policies.ActiveChecksAsync(scope, batches.Select(b => b.PolicyVersion).Distinct().ToArray(), ct);
        if (policies.Count == 0) return [];
        var current = policies.Keys.Max();
        var result = new Dictionary<Guid, ScanCoverage>();
        foreach (var batch in batches)
        {
            var device = byId[batch.DeviceId];
            // A concurrent scan must not be paired with the page's previous device telemetry.
            if (device.ProjectionSequence != batch.Sequence || !policies.TryGetValue(batch.PolicyVersion, out var active)) continue;
            var expected = AgentPlatforms.Checks(device.Platform).Intersect(active).ToHashSet(StringComparer.Ordinal);
            var samples = byBatch[batch.Id].Where(o => expected.Contains(o.CheckId)).ToArray();
            var reported = samples.Select(o => o.CheckId).ToHashSet(StringComparer.Ordinal);
            var missing = expected.Except(reported).Order(StringComparer.Ordinal).ToArray();
            var errors = samples.Where(o => o.CollectionStatus != "collected").GroupBy(o => o.CheckId)
                .OrderBy(g => g.Key, StringComparer.Ordinal).Select(g =>
                {
                    var counts = attempts.GetValueOrDefault((device.Id, g.Key));
                    var reasons = g.Select(o => o.ReasonCode).OfType<string>().Distinct().Order(StringComparer.Ordinal).ToArray();
                    return new CollectionFailure(g.Key, reasons, counts?.Attempts ?? 0, counts?.Failures ?? 0,
                        counts?.ConsecutiveFailures ?? 0, counts?.LastCollectedAt);
                }).ToArray();
            // A v1 fallback is a negotiation limit, not evidence of what the binary supports.
            var unsupported = device is { ConfigSchemaVersion: >= 2, SupportedCheckIds: not null, CapabilitiesObservedAt: not null }
                ? AgentCapabilities.Unsupported(device, policies[current])
                : null;
            result.Add(device.Id, new(batch.CompletedAt, batch.AgentVersion, batch.PolicyVersion, expected.Count, reported.Count,
                missing, AgentJournal.MatchesRequest(device, batch.AgentVersion, batch.PolicyVersion, batch.CompletedAt, reported),
                errors, current, unsupported, unsupported is null ? null : device.CapabilitiesObservedAt));
        }
        return result;
    }
}
