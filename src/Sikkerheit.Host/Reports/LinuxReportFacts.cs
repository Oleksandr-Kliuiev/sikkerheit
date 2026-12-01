using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

internal static class LinuxReportFacts
{
    internal static IReadOnlyList<ReportFact> Read(string id, string? evidence, string language)
    {
        string T(string key) => ReportTexts.Get(key, language);
        if (evidence is null) return [new(T("fact.unavailable"), T("unknownValue"))];
        using var doc = JsonDocument.Parse(evidence); var e = doc.RootElement;
        var fields = id switch
        {
            "LIN-001" => new[] { "totalBytes", "freeBytes" },
            "LIN-002" => ["enabled", "coverage", "technology"],
            "LIN-003" => ["ufwEnabled", "firewalldRunning", "coverage"],
            "LIN-004" => ["permitRootLogin", "passwordAuthentication", "publicKeyAuthentication", "permitEmptyPasswords", "maxAuthenticationTries", "coverage"],
            "LIN-005" => ["periodicEnabled", "updatePackageListsDays", "unattendedUpgradeDays", "upgradeTimerActive", "upgradeTimerEnabled"],
            "LIN-006" => ["apparmorEnabled", "apparmorEnforcingProfiles", "selinuxMode"],
            "LIN-007" or "LIN-008" => ["enabled"],
            "LIN-009" => ["kernelPointerRestriction", "dmesgRestricted", "ptraceScope", "protectedHardlinks", "protectedSymlinks"],
            "LIN-010" => ["distributionId", "versionId", "kernelRelease", "architecture"],
            "LIN-011" => ["count", "membershipScope", "sudoGroupPresent", "wheelGroupPresent"],
            "LIN-012" => ["auditdRunning", "journalStorage", "persistentJournalDirectory", "coverage"],
            _ => [],
        };
        string Value(string field)
        {
            if (!e.TryGetProperty(field, out var v)) return T("unknownValue");
            if (id == "LIN-001" && v.TryGetInt64(out var bytes)) return (bytes / 1073741824d).ToString("0.00", CultureInfo.InvariantCulture) + " GiB";
            return v.ValueKind switch { JsonValueKind.True => T("yes"), JsonValueKind.False => T("no"),
                JsonValueKind.Number => v.GetRawText(), JsonValueKind.String => ReportTexts.Has("value.linux." + v.GetString())
                    ? T("value.linux." + v.GetString()) : v.GetString()![..Math.Min(v.GetString()!.Length, 160)],
                _ => T("unknownValue") };
        }
        return fields.Select(f => new ReportFact(T("fact.linux." + f), Value(f))).ToArray();
    }
}
