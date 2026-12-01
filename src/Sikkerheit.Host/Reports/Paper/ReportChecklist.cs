using Sikkerheit.Contracts;

namespace Sikkerheit.Host.Reports;

/// <summary>One line of «Hva vi sjekker»: a check switched on for the customer and its state at the end of the period.</summary>
/// <param name="State">critical, warning, unknown, ok, info (recorded without assessment), nodata (switched on, no data at all; v13) or na
/// (applies to nothing).</param>
/// <param name="Unit">pc, account, domain, service or whole (a check of the tenant or the organization).</param>
/// <param name="Failing">Names of what has a fresh deviation; accounts are never named.</param>
/// <param name="Reason">From v13, for an informational check: the reason code of the subjects without data, the most common one.</param>
public sealed record ReportChecklistLine(string CheckId, string Group, string State, string Unit, int Total, int Fail, int Unknown,
    IReadOnlyList<string> Failing, string? Reason = null);

/// <summary>
/// Snapshot v12 (INV-349): every check switched on for the customer with at least one subject at the end of the period, built from the
/// coverage pairs of the snapshot. A check is in order only when every subject has a fresh pass; a subject without a fresh answer makes it
/// unknown, never in order, and a fresh deviation outweighs both.
/// From snapshot v13 (INV-350) an informational check tells whether data came: a subject whose last answer carries a reason code has no
/// data, a check without data from any subject is «nodata», and a check of the core stays in its area even when it is not assessed.
/// </summary>
public static class ReportChecklist
{
    /// <summary>Groups in the order of the block: the areas of the core, the other assessed checks, and the checks that only collect data.</summary>
    public static readonly string[] Groups = [.. Catalog.CoreAreas, "other", "nodata", "info"];

    /// <summary>The first snapshot that tells informational checks with and without data apart.</summary>
    public const int DataVersion = 13;

    /// <summary>From v14 (standard policy, INV-352) the list holds the assessed checks only: facts and checks waiting for a source are
    /// not checks of the customer.</summary>
    public const int StandardVersion = 14;

    private static readonly Dictionary<string, int> Order = Catalog.Checks.Select((c, i) => (c.CheckId, i)).ToDictionary(x => x.CheckId, x => x.i, StringComparer.Ordinal);

    private static readonly Dictionary<string, (string Area, int Index)> Core = Catalog.CoreControls
        .SelectMany((control, i) => control.CheckIds.Select(id => (id, control.Area, i)))
        .ToDictionary(x => x.id, x => (x.Area, x.i), StringComparer.Ordinal);

    public static IReadOnlyList<ReportChecklistLine> Build(ReportSnapshot s)
    {
        var lines = new List<ReportChecklistLine>();
        foreach (var check in s.Coverage.Rows.Where(r => r.ActiveAtEnd).GroupBy(r => r.CheckId, StringComparer.Ordinal))
        {
            var rows = check.ToList();
            var required = rows.Where(r => r.Category == "required").ToList();
            var unit = Unit(rows[0].SubjectType);
            if (required.Count > 0)
            {
                // A PC with several volumes is one PC: it deviates when any of its volumes does, and is unknown when any has no fresh answer.
                var subjects = required.GroupBy(r => Key(r, unit), StringComparer.Ordinal).Select(g => (
                    Name: g.Key,
                    Fail: g.Any(r => r is { Fresh: true, Result: "fail" }),
                    Critical: g.Any(r => r is { Fresh: true, Result: "fail", Severity: "critical" }),
                    Unknown: g.Any(r => !(r.Fresh && r.Result is "pass" or "fail")))).ToList();
                var fail = subjects.Where(x => x.Fail).ToList();
                var unknown = subjects.Count(x => !x.Fail && x.Unknown);
                var state = fail.Any(x => x.Critical) ? "critical" : fail.Count > 0 ? "warning" : unknown > 0 ? "unknown" : "ok";
                var failing = unit is "account" or "whole" ? [] : fail.Select(x => x.Name).Order(StringComparer.OrdinalIgnoreCase).ToList();
                lines.Add(new(check.Key, Core.TryGetValue(check.Key, out var core) ? core.Area : "other", state, unit, subjects.Count, fail.Count, unknown, failing));
            }
            else if (s.SnapshotVersion >= StandardVersion && rows.Any(r => r.Category == "informational"))
            {
                continue;
            }
            else if (s.SnapshotVersion >= DataVersion && rows.Any(r => r.Category == "informational"))
            {
                var subjects = rows.Where(r => r.Category == "informational").GroupBy(r => Key(r, unit), StringComparer.Ordinal)
                    .Select(g => (Data: g.All(r => r.ReasonCode is null), Reason: g.Select(r => r.ReasonCode).FirstOrDefault(c => c is not null))).ToList();
                var missing = subjects.Where(x => !x.Data).ToList();
                var reason = missing.GroupBy(x => x.Reason).OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.Ordinal).FirstOrDefault()?.Key;
                var state = missing.Count == subjects.Count ? "nodata" : "info";
                // Data prerequisites of the core (inventory) are facts, not controls: they stay with the recorded checks.
                var group = Core.TryGetValue(check.Key, out var core) && !Catalog.DataPrerequisiteIds.Contains(check.Key) ? core.Area : state;
                lines.Add(new(check.Key, group, state, unit, subjects.Count, 0, missing.Count, [], reason));
            }
            else
            {
                var informational = rows.Where(r => r.Category == "informational").ToList();
                var state = informational.Count > 0 ? "info" : "na";
                var count = (informational.Count > 0 ? informational : rows).Select(r => Key(r, unit)).Distinct(StringComparer.Ordinal).Count();
                lines.Add(new(check.Key, state == "info" ? "info" : Core.TryGetValue(check.Key, out var core) ? core.Area : "other", state, unit, count, 0, 0, []));
            }
        }
        return lines.OrderBy(l => Array.IndexOf(Groups, l.Group))
            .ThenBy(l => Core.TryGetValue(l.CheckId, out var core) && l.Group is not ("info" or "nodata") ? core.Index : int.MaxValue)
            .ThenBy(l => Order.GetValueOrDefault(l.CheckId, int.MaxValue)).ToList();
    }

    private static string Unit(string subjectType) => subjectType switch
    {
        "device" or "volume" => "pc", "user" => "account", "domain" => "domain", "service" => "service", _ => "whole",
    };

    private static string Key(CoveragePair row, string unit) => unit == "pc" && ReportFacts.HostName(row.SubjectName) is { Length: > 0 } host
        ? host : !string.IsNullOrWhiteSpace(row.SubjectName) && unit is "domain" or "service" ? row.SubjectName! : row.SubjectKey;
}
