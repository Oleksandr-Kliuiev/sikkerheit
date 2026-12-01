using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sikkerheit.Host.Agents;

public sealed record AteraSecurityInstall(string Family, string Version, DateTimeOffset InstalledAt);

/// <summary>Reported historical installations only; not effective receipts or evidence of active protection.</summary>
public static partial class AteraSecurityHistory
{
    public static (IReadOnlyList<AteraSecurityInstall>? Items, string? Error) Parse(JsonElement? array, DateTimeOffset now)
    {
        if (array is null) return (null, "history_array_missing");
        var result = new List<AteraSecurityInstall>();
        var invalid = false;
        foreach (var family in new[] { "XProtectPlistConfigData", "XProtectPayloads" })
        {
            var events = new List<AteraSecurityInstall>();
            var bad = false;
            foreach (var row in array.Value.EnumerateArray())
            {
                if (!row.TryGetProperty("name", out var name) || name.ValueKind != JsonValueKind.String) continue;
                var text = name.GetString()!;
                if (text != family && !text.StartsWith(family + " ", StringComparison.Ordinal)) continue;
                var match = InstallName().Match(text);
                if (!match.Success || match.Groups[1].Value != family || !row.TryGetProperty("installDate", out var date)
                    || date.ValueKind != JsonValueKind.String || !ZonedTime().IsMatch(date.GetString()!)
                    || !DateTimeOffset.TryParse(date.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var at)
                    || at > now.AddMinutes(5) || at < DateTimeOffset.UnixEpoch)
                { bad = true; continue; }
                events.Add(new(family, match.Groups[2].Value, at.ToUniversalTime()));
            }
            if (events.Count == 0) { invalid |= bad; continue; }
            var latest = events.Where(e => e.InstalledAt == events.Max(x => x.InstalledAt)).Distinct().ToArray();
            if (bad || latest.Length != 1) { invalid = true; continue; }
            result.Add(latest[0]);
        }
        return (result, invalid ? "history_partial_or_ambiguous" : null);
    }

    [GeneratedRegex(@"^(XProtectPlistConfigData|XProtectPayloads) \(([0-9]{1,10}(?:\.[0-9]{1,10}){0,4})\)$")]
    private static partial Regex InstallName();
    [GeneratedRegex(@"(?:Z|[+-][0-9]{2}:[0-9]{2})$")]
    private static partial Regex ZonedTime();
}
