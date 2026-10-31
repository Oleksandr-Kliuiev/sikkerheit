using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Enrich only already-affected CVEs. KEV membership never establishes product applicability or a safe absence.</summary>
internal static class SoftwareKevFacts
{
    internal static bool ValidCatalog(JsonElement catalog)
    {
        if (!catalog.TryGetProperty("kev", out var source) || source.ValueKind == JsonValueKind.Null) return true;
        if (source.ValueKind != JsonValueKind.Object
            || !DateOnly.TryParseExact(source.GetProperty("catalogVersion").GetString(), "yyyy.MM.dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
            || !source.GetProperty("dateReleased").TryGetDateTimeOffset(out var released)
            || !source.GetProperty("retrievedAt").TryGetDateTimeOffset(out var retrieved)
            || released > retrieved.AddMinutes(5)) return false;
        var ids = catalog.GetProperty("products").EnumerateArray().SelectMany(p => p.GetProperty("advisories").EnumerateArray())
            .Select(a => a.GetProperty("id").GetString()!).ToHashSet(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in source.GetProperty("entries").EnumerateArray())
        {
            var id = entry.GetProperty("id").GetString()!;
            if (!ids.Contains(id) || !seen.Add(id)
                || !DateOnly.TryParseExact(entry.GetProperty("dateAdded").GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var added)
                || added > DateOnly.FromDateTime(released.UtcDateTime)) return false;
        }
        return true;
    }

    internal static bool Add(JsonElement catalog, IReadOnlySet<string> affected, DateTimeOffset observed,
        int maxAgeDays, Dictionary<string, string> arguments)
    {
        arguments["kevStatus"] = "unavailable";
        arguments["kevCves"] = "";
        arguments["kevAffectedCount"] = "0";
        arguments["kevRansomwareCount"] = "0";
        if (!catalog.TryGetProperty("kev", out var source) || source.ValueKind != JsonValueKind.Object) return false;
        if (!ValidCatalog(catalog)) { arguments["kevStatus"] = "invalid_metadata"; return false; }
        var released = source.GetProperty("dateReleased").GetDateTimeOffset();
        var retrieved = source.GetProperty("retrievedAt").GetDateTimeOffset();
        arguments["kevRevision"] = source.GetProperty("catalogVersion").GetString()!;
        arguments["kevSourceAt"] = released.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        arguments["kevSourceSha256"] = source.GetProperty("sha256").GetString()!;
        // A future snapshot cannot be used to decorate an earlier assessment.
        if (released > observed || retrieved > observed || released > retrieved.AddMinutes(5))
        { arguments["kevStatus"] = "invalid_time"; return false; }
        var stale = observed - released > TimeSpan.FromDays(maxAgeDays)
            || observed - retrieved > TimeSpan.FromDays(maxAgeDays);
        arguments["kevStatus"] = stale ? "stale" : "fresh";
        var matches = source.GetProperty("entries").EnumerateArray()
            .Where(entry => affected.Contains(entry.GetProperty("id").GetString()!))
            .GroupBy(entry => entry.GetProperty("id").GetString()!, StringComparer.Ordinal).ToArray();
        // Duplicate CVEs are ambiguous provenance, including contradictory ransomware/triage attributes.
        if (matches.Any(group => group.Count() != 1))
        { arguments["kevStatus"] = "ambiguous"; return false; }
        var valid = matches.Where(group => group.Single().GetProperty("dateAdded").GetDateTime()
            <= released.UtcDateTime.Date).ToArray();
        if (valid.Length != matches.Length) { arguments["kevStatus"] = "invalid_time"; return false; }
        arguments["kevCves"] = string.Join(", ", valid.Select(group => group.Key).Order(StringComparer.Ordinal).Take(20));
        arguments["kevAffectedCount"] = valid.Length.ToString(CultureInfo.InvariantCulture);
        arguments["kevRansomwareCount"] = valid.Count(group => group.Single().GetProperty("ransomwareCampaignUse").GetString() == "known")
            .ToString(CultureInfo.InvariantCulture);
        return valid.Length > 0;
    }
}
