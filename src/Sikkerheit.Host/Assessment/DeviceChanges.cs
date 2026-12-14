using System.Globalization;
using System.Text.Json;
using static Sikkerheit.Host.Assessment.DeviceDiagnosticsReader;

namespace Sikkerheit.Host.Assessment;

internal static class DeviceChanges
{
    private static readonly (string Check, string[] Fields)[] Settings =
    [
        ("WIN-002", ["protectionStatus"]), ("WIN-005", ["domainEnabled", "privateEnabled", "publicEnabled"]),
        ("WIN-006", ["wsusConfigured"]), ("WIN-017", ["tamperProtected", "cloudProtection", "blockAtFirstSeen", "puaProtection"]),
        ("MAC-002", ["enabled"]), ("MAC-003", ["enabled"]), ("MAC-007", ["count"]),
        ("MAC-006", ["automaticCheckEnabled", "automaticDownloadEnabled", "criticalUpdateInstallEnabled"]),
        ("WIN-011", ["editionId", "displayVersion"]), ("MAC-008", ["productVersion", "buildVersion"]),
        ("WIN-036", ["model", "memoryMiB", "logicalCpus"]), ("MAC-016", ["model", "memoryMiB", "logicalCpus"]),
        ("WIN-001", ["totalBytes"]), ("MAC-001", ["totalBytes"]), ("LIN-001", ["totalBytes"]),
    ];

    internal static void Compare(Sample older, Sample newer, List<DeviceChange> result)
    {
        if (older.At >= newer.At) return;
        void Add(string kind, string? item, string? before, string? after) =>
            result.Add(new(newer.At, kind, item, before, after));
        void Change(string kind, string? item, string? before, string? after)
        {
            if (before is null or "unknown" || after is null or "unknown" || before == after) return;
            Add(kind, item, before, after);
        }
        void Pair(string id, Action<JsonElement, JsonElement> compare)
        {
            if (older.Items.TryGetValue(id, out var left) && newer.Items.TryGetValue(id, out var right)
                && left.Subject == right.Subject) compare(left.Data, right.Data);
        }
        foreach (var (id, fields) in Settings)
            Pair(id, (a, b) =>
            {
                foreach (var key in fields)
                    Change(key == "enabled" ? id : key, null, Value(a, key), Value(b, key));
            });
        Pair("WIN-011", (a, b) => Change("build", null, BuildNumber(a), BuildNumber(b)));
        Pair("WIN-008", (a, b) =>
        {
            static HashSet<string?> Members(JsonElement e) =>
                e.GetProperty("members").EnumerateArray().Select(m => m.GetProperty("sid").GetString()).ToHashSet();
            var prior = Members(a);
            var next = Members(b);
            var added = next.Except(prior).Count();
            var removed = prior.Except(next).Count();
            if (added > 0) Add("adminsAdded", null, null, added.ToString(CultureInfo.InvariantCulture));
            if (removed > 0) Add("adminsRemoved", null, null, removed.ToString(CultureInfo.InvariantCulture));
        });
        Pair("WIN-003", (a, b) =>
        {
            Change("realTimeProtectionEnabled", null, Value(a.GetProperty("defender"), "realTimeProtectionEnabled"),
                Value(b.GetProperty("defender"), "realTimeProtectionEnabled"));
            CompareProducts(a, b, "antivirus");
        });
        Pair("WIN-015", (a, b) => CompareProducts(a, b, "app"));
        Pair("MAC-014", (a, b) => CompareProducts(a, b, "mac"));
        void CompareProducts(JsonElement a, JsonElement b, string type)
        {
            var av = type == "antivirus";
            if (!av && (!a.GetProperty("complete").GetBoolean() || !b.GetProperty("complete").GetBoolean())) return;
            var left = Index(a, type);
            var right = Index(b, type);
            foreach (var key in left.Keys.Union(right.Keys, StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal))
            {
                left.TryGetValue(key, out var prior);
                right.TryGetValue(key, out var next);
                if (prior?.Length > 1 || next?.Length > 1) continue;
                var name = Value((next ?? prior!)[0], av ? "provider" : "name");
                var field = av ? "productState" : "version";
                var before = prior is null ? null : Value(prior[0], field);
                var after = next is null ? null : Value(next[0], field);
                if (prior is null) Add(av ? "avAdded" : "appAdded", name, null, after);
                else if (next is null) Add(av ? "avRemoved" : "appRemoved", name, before, null);
                else Change(av ? "avState" : "version", name, before, after);
            }
        }
    }

    // Only associate an exact, unique program stem on two adjacent complete scans. This is not proof of causality.
    internal static CrashCorrelation? Correlate(Sample a, Sample b, IEnumerable<DeviceChange> changes)
    {
        if (b.At - a.At > TimeSpan.FromDays(1) || !a.Items.TryGetValue("WIN-035", out var prior)
            || !b.Items.TryGetValue("WIN-035", out var next) || prior.Subject != next.Subject) return null;
        var name = Value(next.Data, "topApplication");
        if (name is null || !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || name.Length < 7) return null;
        var before = prior.Data.GetProperty("count").GetInt32();
        var after = next.Data.GetProperty("count").GetInt32();
        if (after <= before || before != 0 && !string.Equals(Value(prior.Data, "topApplication"), name, StringComparison.OrdinalIgnoreCase)) return null;
        var increase = next.Data.GetProperty("topCount").GetInt32() - prior.Data.GetProperty("topCount").GetInt32();
        if (increase <= 0 || increase > after) return null;
        bool Matches(string? product) => product != null &&
            (string.Equals(product, name[..^4], StringComparison.OrdinalIgnoreCase) ||
             product.EndsWith(" " + name[..^4], StringComparison.OrdinalIgnoreCase));
        var candidates = changes.Where(c => c.Kind == "version" && Matches(c.Item)).Take(2).ToArray();
        if (candidates.Length != 1 || b.Items["WIN-015"].Data.GetProperty("products").EnumerateArray().Count(x => Matches(Value(x, "name"))) != 1) return null;
        var item = candidates[0];
        return new(b.At, item.Item!, item.Before!, item.After!, increase);
    }

    private static Dictionary<string, JsonElement[]> Index(JsonElement e, string type) => e.GetProperty("products")
        .EnumerateArray().GroupBy(item => type switch
        {
            "mac" => Value(item, "bundleId")!,
            "antivirus" => Value(item, "provider")!,
            _ => JsonSerializer.Serialize(new[] { Value(item, "name"), Value(item, "publisher"),
                Value(item, "architecture"), Value(item, "scope") }),
        }, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);

    private static string? Value(JsonElement e, string key) => e.ValueKind == JsonValueKind.Object &&
        e.TryGetProperty(key, out var value) && value.ValueKind != JsonValueKind.Null ? value.ToString() : null;
    private static string BuildNumber(JsonElement e) => $"{Value(e, "build")}.{Value(e, "ubr")}";
}
