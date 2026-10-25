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
        var catalog = p.GetProperty("catalog");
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
        foreach (var product in products)
        {
            var matches = mappings.Where(m => Same(m, product, "name") && Same(m, product, "publisher")
                && (m.GetProperty("architecture").GetString() == "any" || Same(m, product, "architecture"))).ToArray();
            if (matches.Length != 1) { incomplete = true; continue; }
            var mapping = matches[0];
            var version = product.GetProperty("version").GetString()!;
            var latest = mapping.GetProperty("latestVersion").GetString();
            var comparison = Compare(version, latest);
            if (comparison is null) incomplete = true;
            else if (comparison < 0) updates++;
            if (!mapping.GetProperty("advisoriesComplete").GetBoolean()) incomplete = true;
            foreach (var advisory in mapping.GetProperty("advisories").EnumerateArray())
            {
                var affected = Affected(version, advisory);
                if (affected is null) incomplete = true;
                else if (affected == true) cves.Add(advisory.GetProperty("id").GetString()!);
            }
        }
        var args = new Dictionary<string, string>
        {
            ["revision"] = catalog.GetProperty("revision").GetString()!,
            ["updates"] = updates.ToString(CultureInfo.InvariantCulture),
            ["cves"] = string.Join(", ", cves.Order(StringComparer.Ordinal).Take(20)),
        };
        if (cves.Count > 0 || updates > 0)
            return RuleOutcome.Fail(cves.Count > 0 ? "critical" : "warning", "software.fail", args);
        return incomplete ? RuleOutcome.Unknown("partial_data", "software.unknown", args) : RuleOutcome.Pass("software.pass", args);
    }

    private static RuleOutcome Unknown() => RuleOutcome.Unknown("partial_data", "software.unknown");
    private static bool Same(JsonElement a, JsonElement b, string field) =>
        string.Equals(a.GetProperty(field).GetString(), b.GetProperty(field).GetString(), StringComparison.OrdinalIgnoreCase);

    internal static int? Compare(string? left, string? right)
    {
        var a = Parse(left);
        var b = Parse(right);
        if (a is null || b is null) return null;
        for (var i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            var comparison = (i < a.Length ? a[i] : 0).CompareTo(i < b.Length ? b[i] : 0);
            if (comparison != 0) return comparison;
        }
        return 0;
    }

    private static ulong[]? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 80) return null;
        var parts = text.Split('.');
        if (parts.Length > 8) return null;
        var result = new ulong[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!ulong.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out result[i])) return null;
        return result;
    }

    internal static bool ValidAdvisory(JsonElement advisory)
    {
        var exact = advisory.GetProperty("exactVersion").GetString();
        var si = advisory.GetProperty("startIncluding").GetString();
        var se = advisory.GetProperty("startExcluding").GetString();
        var ei = advisory.GetProperty("endIncluding").GetString();
        var ee = advisory.GetProperty("endExcluding").GetString();
        var bounds = new[] { si, se, ei, ee };
        if (exact is not null) return Parse(exact) is not null && bounds.All(b => b is null);
        if (si is not null && se is not null || ei is not null && ee is not null
            || bounds.Any(b => b is not null && Parse(b) is null)) return false;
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
