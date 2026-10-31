namespace Sikkerheit.Host.Assessment;

/// <summary>A branch-month attestation; null MonthlyKb explicitly attests that no monthly release exists.</summary>
public sealed record PatchCoverageMonth(int BranchBuild, string Month, string? MonthlyKb, bool RequiresEsu,
    Guid VerifiedBy, DateTimeOffset VerifiedAt, string Source);

/// <summary>Evidence of ESU entitlement scoped to a device and to a bounded validity interval.</summary>
public sealed record PatchEsuEvidence(Guid DeviceId, DateTimeOffset ValidFrom, DateTimeOffset ValidUntil,
    Guid VerifiedBy, DateTimeOffset VerifiedAt, string Source);

/// <summary>A verified monthly release with its actual release instant.</summary>
public sealed record PatchCoverageRelease(int BranchBuild, string Month, string Kb, DateTimeOffset ReleaseAt);

public enum PatchCoverageStatus { Complete, Incomplete, EsuUnconfirmed }

/// <summary>
/// Conservative qualification of a patch interval. Not connected to catalog storage or assessments: callers
/// must supply trusted, persisted attestations and verified releases, not infer them from release dates.
/// </summary>
public static class PatchCoverage
{
    public static PatchCoverageStatus Check(int branch, string deviceMonth, string expectedMonth, Guid deviceId,
        DateTimeOffset now, IReadOnlyCollection<PatchCoverageMonth> months, IReadOnlyCollection<PatchCoverageRelease> releases,
        IReadOnlyCollection<PatchEsuEvidence> esu)
    {
        if (deviceId == Guid.Empty || !IsMonth(deviceMonth) || !IsMonth(expectedMonth) ||
            string.CompareOrdinal(deviceMonth, expectedMonth) > 0 ||
            string.CompareOrdinal(deviceMonth, "2000-01") < 0 ||
            string.CompareOrdinal(expectedMonth, now.UtcDateTime.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture)) > 0)
            return PatchCoverageStatus.Incomplete;

        var branchMonths = months.Where(x => x.BranchBuild == branch).GroupBy(x => x.Month)
            .ToDictionary(x => x.Key, x => x.ToList(), StringComparer.Ordinal);
        var esuInstants = new List<DateTimeOffset>();
        foreach (var month in ServerRules.MonthsBetween(deviceMonth, expectedMonth))
        {
            if (!branchMonths.TryGetValue(month, out var records) || records.Count != 1)
                return PatchCoverageStatus.Incomplete;
            var record = records[0];
            if (!ValidProof(record.VerifiedBy, record.VerifiedAt, record.Source, now))
                return PatchCoverageStatus.Incomplete;
            var actual = releases.Where(r => r.BranchBuild == branch && r.Month == month).ToArray();
            if (record.MonthlyKb is null ? actual.Length != 0 :
                actual.Length != 1 || !string.Equals(actual[0].Kb, record.MonthlyKb, StringComparison.Ordinal) ||
                actual[0].ReleaseAt == default || actual[0].ReleaseAt > record.VerifiedAt || actual[0].ReleaseAt > now ||
                actual[0].ReleaseAt.UtcDateTime.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture) != month)
                return PatchCoverageStatus.Incomplete;
            if (record.RequiresEsu && actual.Length == 1 && string.CompareOrdinal(month, deviceMonth) > 0)
                esuInstants.Add(actual[0].ReleaseAt);
        }
        return esuInstants.All(at => esu.Any(proof => proof.DeviceId == deviceId && proof.ValidFrom <= at &&
                   at < proof.ValidUntil && proof.ValidFrom < proof.ValidUntil &&
                   ValidProof(proof.VerifiedBy, proof.VerifiedAt, proof.Source, now)))
            ? PatchCoverageStatus.Complete : PatchCoverageStatus.EsuUnconfirmed;
    }

    private static bool ValidProof(Guid actor, DateTimeOffset verifiedAt, string source, DateTimeOffset now) =>
        actor != Guid.Empty && verifiedAt != default && verifiedAt <= now && !string.IsNullOrWhiteSpace(source);

    private static bool IsMonth(string value) =>
        DateTime.TryParseExact(value, "yyyy-MM", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.None, out _);
}
