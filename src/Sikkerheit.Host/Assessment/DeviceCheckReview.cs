using System.Text.Json;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.Host.Assessment;

public sealed record DeviceReviewFact(DateTimeOffset ObservedAt, string CollectionStatus, JsonElement? Evidence, string Quality);
public sealed record SoftwareReviewItem(string Name, string? InstalledVersion, string? TargetVersion,
    string Architecture, string Scope, string Status, string? Reason);
public sealed record SoftwareReview(string Status, DateTimeOffset? ObservedAt, DateTimeOffset? CatalogFetchedAt,
    bool? InventoryComplete, int OtherProducts, IReadOnlyList<SoftwareReviewItem> Products);
public sealed record PatchReviewGroup(string Kind, int Count, IReadOnlyList<string> Names);
public sealed record PatchReview(string Status, DateTimeOffset? SourceAt, int? RawCount,
    IReadOnlyList<PatchReviewGroup> Groups, bool? RebootRequired, DateTimeOffset? RebootObservedAt);
public sealed record XProtectReview(string Status, DateTimeOffset? ObservedAt, string? ConfigurationReceiptVersion,
    string? PayloadReceiptVersion, string? ConfigurationBundleVersion, string? PayloadBundleVersion,
    bool? AutomaticUpdatesEnabled, DateTimeOffset? HistorySourceAt, IReadOnlyList<AteraSecurityInstall>? History,
    string? HistoryError, bool CurrentProtectionConfirmed = false);
public sealed record DeviceCheckReviewDto(Guid DeviceId, bool InformationalOnly, SoftwareReview? Software,
    PatchReview Updates, XProtectReview? XProtect, DeviceDiagnostics? Diagnostics = null);

/// <summary>Read-only operational guidance; never changes accepted policy, assessment or a finding.</summary>
public static class DeviceCheckReview
{
    internal static bool Fresh(DateTimeOffset? at, DateTimeOffset now, int hours) => at is { } time
        && time <= now.AddMinutes(5) && time >= now.AddHours(-hours);
    internal static JsonElement? Usable(DeviceReviewFact? fact) => fact is { CollectionStatus: "collected", Quality: "fresh" }
        ? fact.Evidence : null;
    private static string? Text(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    private static bool? Flag(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;

    public static SoftwareReview Software(DeviceReviewFact? fact, BrowserVersionSnapshot? catalog, DateTimeOffset now)
    {
        var evidence = Usable(fact);
        var validCatalog = catalog is not null && Fresh(catalog.FetchedAt, now, 24);
        if (evidence is null || !evidence.Value.TryGetProperty("products", out var products) || products.ValueKind != JsonValueKind.Array)
            return new(fact is { Quality: not "fresh" } ? fact.Quality : "unavailable", fact?.ObservedAt, catalog?.FetchedAt, null, 0, []);
        var source = products.EnumerateArray().ToArray();
        var mappings = validCatalog ? BrowserVersionCatalog.Mappings(catalog!) : JsonSerializer.SerializeToElement(Array.Empty<object>());
        var matches = SoftwareProductMatching.Analyze(products, mappings);
        var rows = new List<SoftwareReviewItem>();
        foreach (var match in matches)
        {
            var item = source[match.ProductIndex]; var name = Text(item, "name");
            if (!string.Equals(name, "Google Chrome", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(name, "Microsoft Edge", StringComparison.OrdinalIgnoreCase)) continue;
            var status = validCatalog ? match.VersionStatus : "unknown";
            var reason = !validCatalog ? "catalog_unavailable_or_stale" : match.MatchStatus != "matched"
                ? "product_or_architecture_unmapped" : status == "unknown" ? "version_not_comparable" : null;
            rows.Add(new(name!, Text(item, "version"), match.CatalogIndex is { } i ? Text(mappings[i], "latestVersion") : null,
                Text(item, "architecture") ?? "unknown", Text(item, "scope") ?? "unknown", status, reason));
        }
        return new(!validCatalog ? "unknown" : rows.Count == 0 ? "not_reported"
            : rows.Any(r => r.Status == "outdated") ? "updates_reported"
            : rows.Any(r => r.Status == "unknown") ? "unknown" : "compared",
            fact!.ObservedAt, catalog?.FetchedAt, Flag(evidence.Value, "complete"), source.Length - rows.Count, rows);
    }

    public static PatchReview Patches(string platform, AteraInventoryDevice? external, DeviceReviewFact? reboot, DateTimeOffset now)
    {
        var patch = external?.Patches;
        var usable = external?.Status == "imported" && patch?.Available is not null && Fresh(patch.AvailableAt, now, 24);
        string Kind(AteraPatch row) => platform == "macos" && row.Class == "Upgrades" && row.Name?.StartsWith("macOS ", StringComparison.Ordinal) == true
            ? "os_choices" : row.Class?.ToLowerInvariant() switch
            { "definition updates" => "definitions", "security updates" => "security", "drivers" => "drivers", "upgrades" => "upgrades", _ => "other" };
        var groups = usable ? patch!.Available!.GroupBy(Kind).Select(g => new PatchReviewGroup(g.Key, g.Count(),
            g.Select(p => p.Name ?? "").Where(n => n.Length > 0).Distinct().Take(10).ToArray())).ToArray() : [];
        var native = Usable(reboot);
        return new(usable ? patch!.Available!.Count == 0 ? "none_reported" : "updates_reported" : "unknown",
            patch?.AvailableAt, usable ? patch!.Available!.Count : null, groups,
            native is { } e ? Flag(e, "rebootRequired") : null, reboot?.ObservedAt);
    }

    public static XProtectReview XProtect(DeviceReviewFact? fact, AteraInventoryDevice? external, DateTimeOffset now)
    {
        var evidence = Usable(fact);
        string? Value(string key) => evidence is { } e ? Text(e, key) : null;
        var patch = external?.Patches;
        var historyFresh = external?.Status == "imported" && Fresh(patch?.InstalledAt, now, 24);
        var hasReceipt = Value("configurationVersion") is not null || Value("payloadVersion") is not null;
        var hasBundle = Value("configurationBundleVersion") is not null || Value("payloadBundleVersion") is not null;
        return new(evidence is null ? fact is { Quality: not "fresh" } ? fact.Quality : "unavailable" : hasReceipt ? "receipts_reported"
            : hasBundle ? "bundles_without_receipts" : "receipts_unavailable", fact?.ObservedAt,
            Value("configurationVersion"), Value("payloadVersion"), Value("configurationBundleVersion"), Value("payloadBundleVersion"),
            evidence is { } native ? Flag(native, "automaticSecurityUpdatesEnabled") : null,
            patch?.InstalledAt, historyFresh ? patch?.SecurityHistory : null,
            historyFresh ? patch?.SecurityHistoryError : "history_unavailable_or_stale");
    }
}
