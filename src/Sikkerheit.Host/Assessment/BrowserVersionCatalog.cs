using System.Text.Json;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.Host.Assessment;

public sealed record BrowserVersionTarget(string Name, string Publisher, string Architecture, string Version, string Source);
public sealed record BrowserVersionSnapshot(DateTimeOffset FetchedAt, IReadOnlyList<BrowserVersionTarget> Targets);

/// <summary>Public vendor metadata only. No device inventory, identifiers or credentials are sent to vendors.</summary>
public sealed class BrowserVersionCatalog(IHttpClientFactory clients, TimeProvider clock)
{
    private BrowserVersionSnapshot? _snapshot;
    private readonly SemaphoreSlim _refresh = new(1, 1);
    public BrowserVersionSnapshot? Snapshot => Volatile.Read(ref _snapshot);
    public const string EdgeUrl = "https://edgeupdates.microsoft.com/api/products?view=enterprise";
    public static string ChromeUrl(string architecture) => "https://versionhistory.googleapis.com/v1/chrome/platforms/"
        + (architecture switch { "x64" => "win64", "x86" => "win", "arm64" => "win_arm64", _ => throw new ArgumentException("architecture") })
        + "/channels/stable/versions?pageSize=1&order_by=version%20desc";
    public static bool ValidVersion(string? value) => value is { Length: > 0 and <= 64 }
        && value.Split('.') is { Length: > 0 and <= 8 } parts
        && parts.All(p => p.Length is > 0 and <= 10 && p.All(c => c is >= '0' and <= '9'));

    public async Task RefreshAsync(CancellationToken ct)
    {
        await _refresh.WaitAsync(ct);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var client = clients.CreateClient(nameof(BrowserVersionCatalog));
            async Task<JsonDocument> Read(string url)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                request.Headers.Accept.ParseAdd("application/json");
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                response.EnsureSuccessStatusCode();
                await using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
                using var output = new MemoryStream();
                var block = new byte[8192];
                int read;
                while ((read = await input.ReadAsync(block, timeout.Token)) > 0)
                {
                    if (output.Length + read > 4 * 1024 * 1024) throw new JsonException("Vendor response limit");
                    output.Write(block, 0, read);
                }
                return JsonDocument.Parse(output.ToArray());
            }
            var targets = new List<BrowserVersionTarget>();
            foreach (var arch in new[] { "x86", "x64", "arm64" })
            {
                using var body = await Read(ChromeUrl(arch));
                var rows = body.RootElement.GetProperty("versions");
                if (rows.ValueKind != JsonValueKind.Array || rows.GetArrayLength() != 1) throw new JsonException("Chrome version scope");
                var version = rows[0].GetProperty("version").GetString();
                if (!ValidVersion(version)) throw new JsonException("Chrome version format");
                targets.Add(new("Google Chrome", "Google LLC", arch, version!, ChromeUrl(arch)));
            }
            using var edge = await Read(EdgeUrl);
            targets.AddRange(ParseEdge(edge.RootElement));
            Volatile.Write(ref _snapshot, new(clock.GetUtcNow(), targets));
            SoftwareCatalogSource.Publish(_snapshot!);
        }
        finally { _refresh.Release(); }
    }

    internal static IReadOnlyList<BrowserVersionTarget> ParseEdge(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Array || body.GetArrayLength() > 20) throw new JsonException("Edge products");
        var stable = body.EnumerateArray().Where(p => p.GetProperty("Product").GetString() == "Stable").ToArray();
        if (stable.Length != 1) throw new JsonException("Edge Stable scope");
        var releases = stable[0].GetProperty("Releases");
        if (releases.ValueKind != JsonValueKind.Array || releases.GetArrayLength() > 1000) throw new JsonException("Edge releases");
        var result = new List<BrowserVersionTarget>();
        foreach (var arch in new[] { "x86", "x64", "arm64" })
        {
            var versions = releases.EnumerateArray().Where(r => r.GetProperty("Platform").GetString() == "Windows"
                && r.GetProperty("Architecture").GetString() == arch).Select(r => r.GetProperty("ProductVersion").GetString()).ToArray();
            if (versions.Length == 0 || versions.Any(v => !ValidVersion(v))) throw new JsonException("Edge architecture coverage");
            var latest = versions.Select(v => v!).Aggregate((a, b) => SoftwareProductMatching.Compare(a, b) >= 0 ? a : b);
            result.Add(new("Microsoft Edge", "Microsoft Corporation", arch, latest, EdgeUrl));
        }
        return result;
    }

    public static JsonElement Mappings(BrowserVersionSnapshot snapshot)
    {
        var mappings = new List<object>();
        foreach (var group in snapshot.Targets.GroupBy(t => (t.Name, t.Publisher)))
        {
            // 'any' is explicit applicability for this snapshot, never inferred hardware architecture.
            var all = group.Select(t => t.Architecture).ToHashSet().SetEquals(["x86", "x64", "arm64"])
                && group.Select(t => t.Version).Distinct().Count() == 1;
            foreach (var target in all ? group.Take(1) : group)
                mappings.Add(new { name = target.Name, publisher = target.Publisher, architecture = all ? "any" : target.Architecture,
                    latestVersion = target.Version });
        }
        return JsonSerializer.SerializeToElement(mappings);
    }
}

/// <summary>
/// The WIN-016 catalog the service keeps for every customer (owner decision 2026-12-01): the latest versions of the programs whose
/// vendors publish them (Chrome and Edge), refreshed every 6 hours. A policy without its own catalog uses it. It only says whether a
/// known program is the latest version; it lists no CVEs.
/// </summary>
public static class SoftwareCatalogSource
{
    private static JsonElement? _current;

    public static JsonElement? Current => _current;

    public static JsonElement Build(BrowserVersionSnapshot snapshot)
    {
        var products = BrowserVersionCatalog.Mappings(snapshot).EnumerateArray().Select(m => new Dictionary<string, object?>
        {
            ["name"] = m.GetProperty("name").GetString(), ["publisher"] = m.GetProperty("publisher").GetString(),
            ["architecture"] = m.GetProperty("architecture").GetString(), ["latestVersion"] = m.GetProperty("latestVersion").GetString(),
            ["cpe"] = null, ["advisoriesComplete"] = true, ["advisories"] = Array.Empty<object>(),
        }).ToList();
        return JsonSerializer.SerializeToElement(new Dictionary<string, object?>
        {
            ["revision"] = "vendors-" + snapshot.FetchedAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH", System.Globalization.CultureInfo.InvariantCulture),
            ["publishedAt"] = snapshot.FetchedAt, ["products"] = products, ["kev"] = null,
        }, Sikkerheit.Host.Platform.ApiJson.Options);
    }

    public static void Publish(BrowserVersionSnapshot snapshot) => _current = Build(snapshot);

    /// <summary>For tests: the catalog the service would have, or none.</summary>
    public static void Set(JsonElement? catalog) => _current = catalog;
}

public sealed class BrowserVersionRefresh(BrowserVersionCatalog catalog, AteraInventoryOptions scope,
    TimeProvider clock, ILogger<BrowserVersionRefresh> logger) : BackgroundService
{
    // The catalog serves WIN-016 for every customer, with or without Atera (owner decision 2026-12-01).
    public static bool ShouldRun(IConfiguration configuration, bool inventoryEnabled) => configuration.GetValue("Jobs:Enabled", false)
        && configuration.GetValue("BrowserVersion:Enabled", true);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            if (scope.StopAt is { } stop && clock.GetUtcNow() >= stop) return;
            var success = false;
            try
            {
                await catalog.RefreshAsync(stoppingToken);
                success = true;
                // A refresh that works is visible too: the WIN-016 catalog of every client depends on it.
                logger.LogInformation("Browser version catalog refreshed: {Count} versions", catalog.Snapshot?.Targets.Count ?? 0);
            }
            catch (Exception error) when (error is HttpRequestException or JsonException or InvalidOperationException
                or OperationCanceledException or KeyNotFoundException or IOException)
            {
                if (stoppingToken.IsCancellationRequested) return;
                logger.LogWarning("Browser version metadata refresh unavailable ({Type})", error.GetType().Name);
            }
            await Task.Delay(success ? TimeSpan.FromHours(6) : TimeSpan.FromMinutes(5), clock, stoppingToken);
        }
    }
}
