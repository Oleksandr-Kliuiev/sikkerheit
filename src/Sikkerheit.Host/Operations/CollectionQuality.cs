using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Operations;

public sealed record QualityReason(string ReasonCode, int Count);
public sealed record CheckQuality(string CheckId, int Subjects, int Collected, int Missing, int Unavailable, int Stale,
    DateTimeOffset? LastObservedAt, IReadOnlyList<QualityReason> Reasons);
public sealed record DeviceCompatibility(Guid DeviceId, string DisplayName, string Platform, string? AgentVersion,
    int? ConfigSchemaVersion, DateTimeOffset? LastSeenAt, DateTimeOffset? CapabilitiesObservedAt,
    bool CapabilitiesDeclared, IReadOnlyList<string> UnsupportedCheckIds);
public sealed record QualificationContext(string Environment, string ExecutionContext, string Evidence);
public sealed record CheckQualification(string CheckId, string Source, IReadOnlyList<QualificationContext> Contexts,
    string PositiveNativeCase, string NegativeNativeCase, string MissingNativeCase);
public sealed record CollectionQualityDto(DateTimeOffset AsOf, int PolicyVersion, IReadOnlyList<CheckQuality> Checks,
    IReadOnlyList<DeviceCompatibility> Devices, IReadOnlyList<CheckQualification> Qualification);

public static class CollectionQuality
{
    public static CollectionQualityDto Calculate(SavedFacts facts, JsonElement configuration, int version, DateTimeOffset now)
    {
        var checks = new List<CheckQuality>();
        var outcomes = (facts.Outcomes ?? []).ToDictionary(o => (o.SubjectId, o.CheckId));
        foreach (var definition in Catalog.Checks.Where(c => PolicyImpact.Active(configuration, c.CheckId)))
        {
            var subjects = facts.Subjects.Where(s => facts.Applies(s, definition)).ToArray();
            var rows = subjects.Select(s => facts.Inputs.GetValueOrDefault((s.Id, definition.CheckId))).ToArray();
            var reasons = subjects.Select(s =>
            {
                var row = facts.Inputs.GetValueOrDefault((s.Id, definition.CheckId));
                var outcome = outcomes.GetValueOrDefault((s.Id, definition.CheckId));
                return row is null ? "missing_observation" : row.CollectionStatus != "collected" ? row.ReasonCode ?? "temporary_error"
                    : outcome?.Result == "unknown" ? outcome.ReasonCode : null;
            }).GroupBy(reason => reason).Where(g => g.Key is not null)
                .Select(g => new QualityReason(g.Key!, g.Count())).OrderBy(r => r.ReasonCode, StringComparer.Ordinal).ToArray();
            checks.Add(new(definition.CheckId, subjects.Length, rows.Count(r => r?.CollectionStatus == "collected"),
                rows.Count(r => r is null), rows.Count(r => r is { CollectionStatus: not "collected" }),
                subjects.Count(s => facts.Stale(s, definition.CheckId, configuration, now)),
                rows.Where(r => r is not null).Select(r => (DateTimeOffset?)r!.ObservedAt).Max(), reasons));
        }
        var active = configuration.GetProperty("activeCheckIds").EnumerateArray().Select(x => x.GetString()!).ToArray();
        var devices = facts.Devices.Select(d => new DeviceCompatibility(d.Id, d.DisplayName, d.Platform, d.AgentVersion,
            d.ConfigSchemaVersion, d.LastSeenAt, d.CapabilitiesObservedAt, d.SupportedCheckIds is not null,
            active.Where(id => AgentPlatforms.Owns(d.Platform, id)).Except(AgentCapabilities.Supported(d, d.ConfigSchemaVersion ?? 1))
                .Order(StringComparer.Ordinal).ToArray())).ToArray();
        return new(now, version, checks, devices, Qualifications());
    }

    /// <summary>Read-only OS evidence is scoped to the recorded artifacts, never an attestation of a later binary.</summary>
    public static CheckQualification[] Qualifications() => Catalog.Checks.Select(c => new CheckQualification(c.CheckId, c.Source,
        c.CheckId switch
        {
            "WIN-024" => [new("Windows 10 19045 / x64", "LocalSystem; 13 OS comparisons", "2026-10-23-advanced-expansion"),
                new("Windows 11 26300 / arm64", "LocalSystem; 13 OS comparisons", "2026-10-23-advanced-expansion")],
            "MAC-009" => [new("macOS 26.6.2 / arm64", "user UID 501; corrected screenLock parser", "2026-10-23-advanced-expansion"),
                new("macOS 26.6.2 / arm64", "root; console reads UID 501; corrected parser", "2026-10-23-advanced-expansion"),
                new("macOS 26.6.2 / arm64", "installed system launchd; console UID 501 bootstrap", "2026-10-23-macos-mini-launchd")],
            "MAC-010" => [new("macOS 26.6.2 / arm64", "root; console reads UID 501", "2026-10-23-advanced-expansion"),
                new("macOS 26.6.2 / arm64", "installed system launchd; frozen PKG", "2026-10-23-macos-mini-launchd")],
            _ when c.CheckId.StartsWith("WIN-", StringComparison.Ordinal) =>
                [new("Windows 10 19045 / x64", "LocalSystem; historical collector artifact", "2026-10-23-platform-six-checks")],
            _ when string.CompareOrdinal(c.CheckId, "MAC-001") >= 0 && string.CompareOrdinal(c.CheckId, "MAC-008") <= 0 =>
                [new("macOS 26.6.2 / arm64", "user; historical collector artifact", "2026-10-23-platform-six-checks"),
                    new("macOS 26.6.2 / arm64", "installed system launchd; frozen PKG", "2026-10-23-macos-mini-launchd")],
            _ => [],
        }, "not_recorded", "not_recorded", c.CheckId is "MAC-009" or "MAC-010" ? "recorded" : "not_recorded")).ToArray();
}
