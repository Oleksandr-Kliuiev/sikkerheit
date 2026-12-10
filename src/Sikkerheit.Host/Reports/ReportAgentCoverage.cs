using System.Text.Json;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// The customer's workstations in Atera at the end of the period and how many of them the Sikkerheit agent does not cover (snapshot v15):
/// «Ikke kontrollert» names them, since a PC without the agent is never checked.
/// </summary>
public sealed record ReportAgentCoverage(int AteraPcs, int WithoutAgent, DateTimeOffset ObservedAt);

public static class ReportAgentCoverageData
{
    /// <summary>From the last SYS-004 evidence before the end, when the check is watched and the Atera list was complete.</summary>
    public static async Task<ReportAgentCoverage?> ReadAsync(DbScope scope, Guid org, DateTimeOffset end, CoverageResult coverage, CancellationToken ct)
    {
        if (!coverage.Rows.Any(r => r is { CheckId: "SYS-004", SubjectType: "organization", ActiveAtEnd: true, Category: "required" })) return null;
        var evidence = await AssuranceEvidence.LatestAsync(scope, org, end, ["SYS-004"], ct);
        return evidence.TryGetValue("SYS-004", out var e) ? From(e) : null;
    }

    /// <summary>A row is covered only when its agent is present; missing, stale, unmapped and conflicting agents are gaps.</summary>
    public static ReportAgentCoverage? From(JsonElement evidence)
    {
        if (evidence.ValueKind != JsonValueKind.Object || !evidence.TryGetProperty("atera", out var atera)
            || !atera.TryGetProperty("complete", out var complete) || complete.ValueKind != JsonValueKind.True
            || !atera.TryGetProperty("observedAt", out var observed) || observed.ValueKind != JsonValueKind.String
            || !evidence.TryGetProperty("devices", out var devices) || devices.ValueKind != JsonValueKind.Array) return null;
        var rows = devices.EnumerateArray().ToList();
        if (rows.Count == 0) return null;
        var without = rows.Count(r => !(r.TryGetProperty("agent", out var agent) && agent.ValueKind == JsonValueKind.String && agent.GetString() == "present"));
        return new ReportAgentCoverage(rows.Count, without, observed.GetDateTimeOffset());
    }
}
