using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.PilotNetwork;

internal sealed record WireRequest(string Path, byte[] Body, IReadOnlyDictionary<string, string> Headers);
internal sealed record WireReply(int Status, byte[] Body, bool DropAfterCommit = false)
{
    internal static WireReply Json(int status, object value, bool drop = false) => new(status, JsonSerializer.SerializeToUtf8Bytes(value), drop);
    internal static WireReply Problem(int status, string code) => Json(status, new
    {
        type = "https://contracts.sikkerheit.example.invalid/problems/" + code,
        title = code, status, code, correlationId = Guid.NewGuid().ToString("D"),
    });
}

internal static class Wire
{
    internal const int MaxBody = 262144;
    internal static string Hash(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    internal static string Hash(string text) => Hash(Encoding.UTF8.GetBytes(text));
    internal static string Time(DateTimeOffset stamp) => stamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
    internal static DateTimeOffset Stamp(string value)
    {
        if (!value.EndsWith('Z')) throw new ArgumentException("UTC required");
        return DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
    }
    internal static string Text(JsonObject input, string key, int maximum = 256)
    {
        var value = input[key]?.GetValue<string>() ?? throw new ArgumentException("Missing field");
        if (value.Length is 0 || value.Length > maximum || value.Any(char.IsControl)) throw new ArgumentException("Field bound");
        return value;
    }
    internal static string Id(JsonObject input, string key)
    {
        var value = Text(input, key, 36);
        if (!Guid.TryParseExact(value, "D", out var id) || id == Guid.Empty || id.ToString("D") != value) throw new ArgumentException("Canonical UUID required");
        return value;
    }
    internal static long Number(JsonObject input, string key, long minimum, long maximum)
    {
        var value = input[key]?.GetValue<long>() ?? throw new ArgumentException("Missing integer");
        if (value < minimum || value > maximum) throw new ArgumentException("Integer bound");
        return value;
    }
    internal static JsonObject Parse(byte[] body)
    {
        if (body.Length is 0 or > MaxBody) throw new ArgumentException("JSON bound");
        using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 32 });
        Unique(doc.RootElement);
        return JsonNode.Parse(body) as JsonObject ?? throw new ArgumentException("Object required");
    }
    private static void Unique(JsonElement node)
    {
        if (node.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in node.EnumerateObject()) { if (!seen.Add(entry.Name)) throw new ArgumentException("Duplicate member"); Unique(entry.Value); }
        }
        else if (node.ValueKind == JsonValueKind.Array) foreach (var item in node.EnumerateArray()) Unique(item);
    }
    internal static void Fields(JsonObject input, string[] required, string[]? optional = null)
    {
        var allowed = required.Concat(optional ?? []).ToHashSet(StringComparer.Ordinal);
        if (required.Any(name => !input.ContainsKey(name)) || input.Any(pair => !allowed.Contains(pair.Key))) throw new ArgumentException("Closed fields required");
    }
    internal static bool Hex(string value) => value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
