using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Agents;

public static class AgentCapabilities
{
    public static void Record(Device device, JsonElement body, DateTimeOffset now)
    {
        if (device.Platform == AgentPlatforms.Linux && JsonNumbers.Int32(body.GetProperty("configSchemaVersion")) != 2)
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "Linux requires configuration v2");
        if (JsonNumbers.Int32(body.GetProperty("configSchemaVersion")) == 1)
        {
            device.SupportedCheckIds = null;
            device.CapabilitiesObservedAt = null;
            return;
        }
        var ids = body.GetProperty("supportedCheckIds").EnumerateArray().Select(x => x.GetString()!).ToArray();
        if (ids.Any(x => !AgentPlatforms.Owns(device.Platform, x)))
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "capability platform mismatch");
        device.SupportedCheckIds = JsonSerializer.Serialize(ids.Order(StringComparer.Ordinal));
        device.CapabilitiesObservedAt = now;
    }

    public static string[] Supported(Device device, int schemaVersion)
    {
        if (schemaVersion >= 2 && device.SupportedCheckIds is { } json)
            return JsonSerializer.Deserialize<string[]>(json)!;
        if (device.Platform == AgentPlatforms.Linux) return [];
        // Frozen v1 agents cannot parse future enum members. Development versions do not identify exact binaries.
        var count = device.Platform == "macos" ? 8 : 11;
        var prefix = device.Platform == "macos" ? "MAC-" : "WIN-";
        return Enumerable.Range(1, count).Select(i => prefix + i.ToString("000", System.Globalization.CultureInfo.InvariantCulture)).ToArray();
    }

    internal static string[] Unsupported(Device device, IEnumerable<string> active) =>
        active.Where(id => AgentPlatforms.Owns(device.Platform, id))
            .Except(Supported(device, device.ConfigSchemaVersion ?? 1)).Order(StringComparer.Ordinal).ToArray();

    public static JsonObject Negotiate(object configuration, Device device, int schemaVersion)
    {
        var value = JsonSerializer.SerializeToNode(configuration, ApiJson.Options)!.AsObject();
        var wanted = value["activeCheckIds"]!.AsArray().Select(n => n!.GetValue<string>()).ToArray();
        var supported = Supported(device, schemaVersion).ToHashSet(StringComparer.Ordinal);
        value["activeCheckIds"] = new JsonArray(wanted.Where(supported.Contains).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
        if (schemaVersion >= 2)
            // Published v2 binaries have a closed embedded enum even for this descriptive field.
            // Do not send a newly introduced ID to an agent which cannot parse it. The full policy
            // and policy-minus-capabilities coverage remain authoritative on the server/backoffice.
            value["unsupportedCheckIds"] = new JsonArray();
        return value;
    }
}
