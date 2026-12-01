using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Host.Assessment;

/// <summary>
/// SYS-010 (03 «Правило SYS-010»): the programs of the fresh WIN-015 inventory that the client list names. A match is a fail
/// even on a partial inventory; no match on a partial or missing inventory is unknown, never pass.
/// </summary>
public static class UnwantedSoftwareRules
{
    private const int MaxMatches = 100;
    private const int NamesInExplanation = 5;

    public static ServerOutcome Evaluate(JsonElement? inventory, JsonElement parameters)
    {
        var rules = parameters.GetProperty("rules").EnumerateArray().Select(r => (Name: r.GetProperty("name").GetString()!,
            Publisher: r.GetProperty("publisher").ValueKind == JsonValueKind.String ? r.GetProperty("publisher").GetString() : null,
            Severity: r.GetProperty("severity").GetString()!)).ToArray();
        // Without a list there is nothing to look for: no finding and no missing data (the check is not configured).
        if (rules.Length == 0) return new(RuleOutcome.Pass("unwanted.not_configured"), null);
        if (inventory is not { } e) return new(RuleOutcome.Unknown("missing_observation", "unwanted.no_inventory"), null);
        var complete = e.GetProperty("complete").GetBoolean();
        var products = e.GetProperty("products").EnumerateArray().ToArray();
        var matches = new List<(JsonElement Product, string Severity)>();
        foreach (var product in products)
        {
            var name = product.GetProperty("name").GetString()!;
            var publisher = product.GetProperty("publisher").GetString()!;
            var hits = rules.Where(r => Contains(name, r.Name) && (r.Publisher is null || Contains(publisher, r.Publisher))).ToArray();
            if (hits.Length > 0) matches.Add((product, hits.Any(h => h.Severity == "critical") ? "critical" : "warning"));
        }
        var evidence = new JsonObject
        {
            ["complete"] = complete, ["products"] = products.Length, ["rules"] = rules.Length,
            ["matches"] = new JsonArray(matches.Take(MaxMatches).Select(m => (JsonNode)new JsonObject
            {
                ["name"] = m.Product.GetProperty("name").GetString(), ["publisher"] = m.Product.GetProperty("publisher").GetString(),
                ["version"] = m.Product.GetProperty("version").GetString(), ["scope"] = m.Product.GetProperty("scope").GetString(),
                ["severity"] = m.Severity,
            }).ToArray()),
        };
        if (matches.Count > 0)
        {
            var names = matches.Select(m => m.Product.GetProperty("name").GetString()!).Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray();
            var shown = string.Join(", ", names.Take(NamesInExplanation)) + (names.Length > NamesInExplanation ? ", …" : "");
            return new(RuleOutcome.Fail(matches.Any(m => m.Severity == "critical") ? "critical" : "warning", "unwanted.found",
                new Dictionary<string, string> { ["count"] = names.Length.ToString(CultureInfo.InvariantCulture), ["names"] = shown }), evidence);
        }
        return complete
            ? new(RuleOutcome.Pass("unwanted.none"), evidence)
            : new(RuleOutcome.Unknown("partial_data", "unwanted.partial"), evidence);
    }

    private static bool Contains(string value, string part) =>
        CultureInfo.InvariantCulture.CompareInfo.IndexOf(value, part, CompareOptions.IgnoreCase) >= 0;
}
