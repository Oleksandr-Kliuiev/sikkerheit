using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Exact curated product mappings and numeric version ranges. No fuzzy CPE/name guesses.</summary>
internal static class SoftwareVersionRules
{
    public static RuleOutcome Evaluate(RuleInput? inventory, JsonElement p, DateTimeOffset observed)
    {
        if (inventory is not { CollectionStatus: "collected" })
            return RuleOutcome.Unknown("applicability_input_missing", "win.applicability_input_missing");
        // A policy without its own catalog uses the one the service keeps for every customer (SoftwareCatalogSource).
        var catalog = p.GetProperty("catalog");
        if (catalog.ValueKind != JsonValueKind.Object && SoftwareCatalogSource.Current is { } shared) catalog = shared;
        if (catalog.ValueKind != JsonValueKind.Object) return Unknown();
        var published = catalog.GetProperty("publishedAt").GetDateTimeOffset();
        if (published > observed || observed - published > TimeSpan.FromDays(p.GetProperty("maxCatalogAgeDays").GetInt32()))
            return Unknown();
        var evidence = inventory.Evidence!.Value;
        var products = evidence.GetProperty("products").EnumerateArray().ToArray();
        var mappings = catalog.GetProperty("products").EnumerateArray().ToArray();
        var incomplete = !evidence.GetProperty("complete").GetBoolean() || products.Length == 0;
        var updates = 0;
        var cves = new HashSet<string>(StringComparer.Ordinal);
        // The programs the technician has to update, by name: «Google Chrome 141.0.1 → 142.0.3».
        var named = new List<string>();
        foreach (var match in SoftwareProductMatching.Analyze(evidence.GetProperty("products"), catalog.GetProperty("products")))
        {
            // Only known programs are checked (owner decision 2026-12-01): one outside the catalog is not a gap; two catalog
            // entries for one program are.
            if (match.CatalogIndex is not { } catalogIndex) { if (match.MatchCount > 1) incomplete = true; continue; }
            var product = products[match.ProductIndex];
            var mapping = mappings[catalogIndex];
            var version = product.GetProperty("version").GetString()!;
            if (match.VersionStatus == "unknown") incomplete = true;
            else if (match.VersionStatus == "outdated") updates++;
            if (!mapping.GetProperty("advisoriesComplete").GetBoolean()) incomplete = true;
            var vulnerable = false;
            foreach (var advisory in mapping.GetProperty("advisories").EnumerateArray())
            {
                var affected = Affected(version, advisory);
                if (affected is null) incomplete = true;
                else if (affected == true) { cves.Add(advisory.GetProperty("id").GetString()!); vulnerable = true; }
            }
            if (match.VersionStatus == "outdated")
                named.Add($"{product.GetProperty("name").GetString()} {version} \u2192 {mapping.GetProperty("latestVersion").GetString()}");
            else if (vulnerable) named.Add($"{product.GetProperty("name").GetString()} {version}");
        }
        var args = new Dictionary<string, string>
        {
            ["revision"] = catalog.GetProperty("revision").GetString()!,
            ["updates"] = updates.ToString(CultureInfo.InvariantCulture),
            ["cves"] = string.Join(", ", cves.Order(StringComparer.Ordinal).Take(20)),
            ["products"] = Named(named),
        };
        var knownExploited = SoftwareKevFacts.Add(catalog, cves, observed, p.GetProperty("maxCatalogAgeDays").GetInt32(), args);
        // The «named» texts list the programs; rows stored before them keep the older keys and their own arguments.
        if (cves.Count > 0 || updates > 0)
            return RuleOutcome.Fail(cves.Count > 0 ? "critical" : "warning", knownExploited
                ? args["kevStatus"] == "fresh" ? "software.kev_fail_named" : "software.kev_stale_fail_named"
                : cves.Count > 0 ? "software.fail_named" : "software.outdated_named", args);
        return incomplete ? RuleOutcome.Unknown("partial_data", "software.unknown", args) : RuleOutcome.Pass("software.pass", args);
    }

    private static RuleOutcome Unknown() => RuleOutcome.Unknown("partial_data", "software.unknown");

    /// <summary>At most ten programs by name, in a stable order; the rest as a count.</summary>
    private static string Named(List<string> named)
    {
        var distinct = named.Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToList();
        var shown = string.Join("; ", distinct.Take(10));
        return distinct.Count > 10 ? $"{shown}; +{distinct.Count - 10}" : shown;
    }
    internal static int? Compare(string? left, string? right) => SoftwareProductMatching.Compare(left, right);

    internal static bool ValidAdvisory(JsonElement advisory)
    {
        var exact = advisory.GetProperty("exactVersion").GetString();
        var si = advisory.GetProperty("startIncluding").GetString();
        var se = advisory.GetProperty("startExcluding").GetString();
        var ei = advisory.GetProperty("endIncluding").GetString();
        var ee = advisory.GetProperty("endExcluding").GetString();
        var bounds = new[] { si, se, ei, ee };
        if (exact is not null) return Compare(exact, exact) is not null && bounds.All(b => b is null);
        if (si is not null && se is not null || ei is not null && ee is not null
            || bounds.Any(b => b is not null && Compare(b, b) is null)) return false;
        if ((si ?? se) is { } start && (ei ?? ee) is { } end)
        {
            var compare = Compare(start, end);
            if (compare > 0 || compare == 0 && (se is not null || ee is not null)) return false;
        }
        return true;
    }

    private static bool? Affected(string version, JsonElement advisory)
    {
        if (!ValidAdvisory(advisory)) return null;
        var exact = advisory.GetProperty("exactVersion").GetString();
        if (exact is not null) return Compare(version, exact) is { } cmp ? cmp == 0 : null;
        foreach (var (field, start, inclusive) in new[] { ("startIncluding", true, true), ("startExcluding", true, false),
            ("endIncluding", false, true), ("endExcluding", false, false) })
        {
            var bound = advisory.GetProperty(field).GetString();
            if (bound is null) continue;
            var compare = Compare(version, bound);
            if (compare is null) return null;
            if (start && (compare < 0 || !inclusive && compare == 0) || !start && (compare > 0 || !inclusive && compare == 0))
                return false;
        }
        return Compare(version, version) is null ? null : true;
    }
}
