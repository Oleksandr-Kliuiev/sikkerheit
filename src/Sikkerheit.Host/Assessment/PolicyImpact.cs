using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

public sealed record ImpactCounts(int Critical, int Warning, int Unknown, int Pass, int Informational, int NotApplicable, int Inactive);
public sealed record ImpactTransition(string CheckId, string Before, string After, int Count);
public sealed record PolicyImpactDto(int PolicyVersion, string RuleVersion, DateTimeOffset EvaluatedAt,
    int Subjects, int Pairs, int StalePairs, ImpactCounts Before, ImpactCounts After, IReadOnlyList<ImpactTransition> Transitions);

public static class PolicyImpact
{
    public static PolicyImpactDto Calculate(SavedFacts facts, JsonElement before, JsonElement after,
        int version, ReleaseCatalogView catalog, DateTimeOffset now, IReadOnlyDictionary<Guid, PatchQualification>? qualifications = null)
    {
        var countsBefore = new List<string>(); var countsAfter = new List<string>();
        var transitions = new Dictionary<(string Id, string Before, string After), int>();
        var stale = 0;
        var devices = facts.Devices.ToDictionary(d => d.Id);
        var deviceSubjects = facts.Subjects.Where(s => s.Type == "device" && s.DeviceId is not null).ToDictionary(s => s.Id);
        var deviceInputs = facts.Inputs.Where(p => deviceSubjects.ContainsKey(p.Key.Item1))
            .GroupBy(p => deviceSubjects[p.Key.Item1].DeviceId!.Value).ToDictionary(g => g.Key,
                g => (IReadOnlyDictionary<string, RuleInput>)g.ToDictionary(p => p.Key.Item2,
                    p => WindowsEvaluator.ToInput(p.Value, deviceSubjects[p.Key.Item1])));
        foreach (var subject in facts.Subjects)
        {
            var contexts = subject.DeviceId is { } deviceId ? deviceInputs.GetValueOrDefault(deviceId) ?? new Dictionary<string, RuleInput>()
                : new Dictionary<string, RuleInput>();
            var device = subject.DeviceId is { } did ? devices.GetValueOrDefault(did) : null;
            var context = new WindowsContext(false, contexts, device?.RebootEpisodeSince) { EvaluatedAt = now };
            var inventory = subject.DeviceId is { } inventoryDevice && facts.ServerInventory?.GetValueOrDefault(inventoryDevice) is { } inventoryRow
                ? WindowsEvaluator.ToInput(inventoryRow, subject) : context.Input("WIN-011");
            foreach (var definition in Catalog.Checks.Where(c => facts.Applies(subject, c)))
            {
                var id = definition.CheckId;
                var oldActive = Active(before, id); var newActive = Active(after, id);
                if (!oldActive && !newActive) continue;
                var input = facts.Input(subject, id, now);
                var qualification = subject.DeviceId is { } qid && qualifications is not null ? qualifications.GetValueOrDefault(qid) : null;
                var oldState = oldActive ? State(Evaluate(input, id, before, context, catalog, inventory, now, qualification)) : "inactive";
                var newState = newActive ? State(Evaluate(input, id, after, context, catalog, inventory, now, qualification)) : "inactive";
                countsBefore.Add(oldState); countsAfter.Add(newState);
                if (newActive && facts.Stale(subject, id, after, now)) stale++;
                var key = (id, oldState, newState);
                transitions[key] = transitions.GetValueOrDefault(key) + 1;
                if (countsAfter.Count > SavedFacts.MaxPairs)
                    throw new Platform.ApiProblemException(ProblemCodes.SchemaViolation, "Preview pair limit exceeded");
            }
        }
        return new(version, RuleEngine.RuleVersion, now, facts.Subjects.Count, countsAfter.Count, stale,
            Counts(countsBefore), Counts(countsAfter), transitions.OrderBy(p => p.Key.Id, StringComparer.Ordinal)
                .ThenBy(p => p.Key.Before, StringComparer.Ordinal).ThenBy(p => p.Key.After, StringComparer.Ordinal)
                .Select(p => new ImpactTransition(p.Key.Id, p.Key.Before, p.Key.After, p.Value)).ToArray());
    }

    public static bool Active(JsonElement configuration, string id) => configuration.GetProperty("checks").TryGetProperty(id, out _) &&
        (id.StartsWith("SYS-", StringComparison.Ordinal) || configuration.GetProperty("activeCheckIds")
            .EnumerateArray().Any(x => x.GetString() == id));

    private static RuleOutcome Evaluate(RuleInput? input, string id, JsonElement config, WindowsContext context,
        ReleaseCatalogView catalog, RuleInput? inventoryInput, DateTimeOffset now, PatchQualification? qualification)
    {
        if (id.StartsWith("WIN-", StringComparison.Ordinal)) return WindowsRules.Evaluate(input, id, config, context);
        if (id.StartsWith("MAC-", StringComparison.Ordinal)) return MacRules.Evaluate(input, id, config, false);
        if (id.StartsWith("LIN-", StringComparison.Ordinal)) return LinuxRules.Evaluate(input, id, config, false);
        if (id is not ("SYS-001" or "SYS-002" or "SYS-003")) return RuleEngine.Evaluate(input, id, config);
        var check = config.GetProperty("checks").GetProperty(id);
        RuleOutcome outcome;
        if (id == "SYS-001") outcome = RuleOutcome.Pass("sys-001.freshness");
        else if (inventoryInput is not { CollectionStatus: "collected", Evidence: { } evidence } inventory ||
            inventory.ObservedAt is null || inventory.ObservedAt > now || now - inventory.ObservedAt > TimeSpan.FromHours(
                config.GetProperty("checks").GetProperty("WIN-011").GetProperty("freshnessWindowHours").GetInt32()))
            outcome = RuleOutcome.Unknown("os_inventory_missing", "sys.os_inventory_missing");
        else outcome = id == "SYS-002" ? ServerRules.OsSupport(evidence, now).Outcome
            : ServerRules.PatchLevel(evidence, catalog, check.GetProperty("parameters"), now, qualification).Outcome;
        return check.GetProperty("assessmentMode").GetString() == "informational"
            ? outcome with { Result = null, Severity = null } : outcome;
    }

    public static string State(RuleOutcome outcome) => outcome.Result == "fail" ? outcome.Severity! : outcome.Result ?? "informational";
    private static ImpactCounts Counts(List<string> values) => new(values.Count(x => x == "critical"), values.Count(x => x == "warning"),
        values.Count(x => x == "unknown"), values.Count(x => x == "pass"), values.Count(x => x == "informational"),
        values.Count(x => x == "not_applicable"), values.Count(x => x == "inactive"));
}
