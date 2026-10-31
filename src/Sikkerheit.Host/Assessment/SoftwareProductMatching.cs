using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Shared exact identity and numeric version logic for WIN-016 and the offline operator tool.</summary>
internal static class SoftwareProductMatching
{
    internal sealed record Match(int ProductIndex, int? CatalogIndex, int MatchCount, string MatchStatus, string VersionStatus);

    internal static Match[] Analyze(JsonElement products, JsonElement catalog)
    {
        var mappings = catalog.EnumerateArray().ToArray();
        return products.EnumerateArray().Select((product, index) =>
        {
            var candidates = mappings.Select((mapping, catalogIndex) => (mapping, catalogIndex)).Where(row =>
                Same(row.mapping, product, "name") && Same(row.mapping, product, "publisher")
                && (row.mapping.GetProperty("architecture").GetString() == "any"
                    || Same(row.mapping, product, "architecture"))).ToArray();
            if (candidates.Length != 1)
                return new Match(index, null, candidates.Length, candidates.Length == 0 ? "unmapped" : "ambiguous", "unknown");
            var candidate = candidates[0];
            var comparison = Compare(product.GetProperty("version").GetString(), candidate.mapping.GetProperty("latestVersion").GetString());
            var status = comparison switch { < 0 => "outdated", 0 => "current", > 0 => "newer_than_catalog", _ => "unknown" };
            return new Match(index, candidate.catalogIndex, 1, "matched", status);
        }).ToArray();
    }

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
        if (text.Any(character => character != '.' && (character < '0' || character > '9'))) return null;
        var parts = text.Split('.');
        if (parts.Length > 8) return null;
        var result = new ulong[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!ulong.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out result[i])) return null;
        return result;
    }
}
