using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Organizations;

/// <summary>The schema allowlists portable fields. Identity lists, tenant binding, editions and schedules never merge.</summary>
public static class PolicyTemplateContent
{
    /// <summary>The template's name becomes the reason of every check outside the core that it newly activates.</summary>
    public static JsonElement Merge(ContractSchemas schemas, JsonElement current, JsonElement content, string templateName)
    {
        if (schemas.ValidateComponent("PolicyTemplateContent", content).Count != 0)
        {
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "invalid portable template content");
        }
        var result = JsonNode.Parse(current.GetRawText())!.AsObject();
        var defaults = new PolicyRules(schemas);
        if (content.GetProperty("scope").GetString() == "core") ApplyCore(result, defaults);
        else ApplyContent(result, content, defaults);
        foreach (var id in Catalog.Checks.Select(c => c.CheckId).Where(PolicyRules.NeedsReason))
        {
            if (result["checks"]![id] is not JsonObject check) continue;
            if (!Active(result, id)) check.Remove("enabledReason");
            else if (!check.ContainsKey("enabledReason") && !Assessment.PolicyImpact.Active(current, id)) check["enabledReason"] = templateName;
        }
        var configuration = JsonSerializer.SerializeToElement(result);
        if (schemas.ValidateComponent("PolicyConfiguration", configuration).Count != 0)
        {
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "template result violates policy schema");
        }
        PolicyRules.Validate(configuration, tenantKnown: true);
        return configuration;
    }

    /// <summary>Kjerne: exactly the core and its data; the settings of each check stay as the client has them.</summary>
    private static void ApplyCore(JsonObject result, PolicyRules defaults)
    {
        var checks = result["checks"]!.AsObject();
        result["activeCheckIds"] = new JsonArray(Catalog.CoreActiveIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        foreach (var id in Catalog.CoreCheckIds.Concat(Catalog.CorePrerequisiteIds).Where(id => checks[id] is null)) checks[id] = defaults.CheckDefaults(id);
        foreach (var id in Catalog.OffByDefaultServerIds) checks.Remove(id);
    }

    private static void ApplyContent(JsonObject result, JsonElement content, PolicyRules defaults)
    {
        var checks = content.GetProperty("checks");
        var selected = content.GetProperty("activeCheckIds").EnumerateArray().Select(x => x.GetString()!).ToHashSet();
        var active = result["activeCheckIds"]!.AsArray().Select(x => x!.GetValue<string>())
            .Where(id => !checks.TryGetProperty(id, out _) || selected.Contains(id)).ToList();
        active.AddRange(selected.Where(id => !active.Contains(id)).Order(StringComparer.Ordinal));
        result["activeCheckIds"] = new JsonArray(active.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        foreach (var check in checks.EnumerateObject())
        {
            if (result["checks"]![check.Name] is null) result["checks"]![check.Name] = defaults.CheckDefaults(check.Name);
            var target = result["checks"]![check.Name]!.AsObject();
            target["assessmentMode"] = JsonNode.Parse(check.Value.GetProperty("assessmentMode").GetRawText());
            target["freshnessWindowHours"] = JsonNode.Parse(check.Value.GetProperty("freshnessWindowHours").GetRawText());
            foreach (var parameter in check.Value.GetProperty("parameters").EnumerateObject())
            {
                target["parameters"]![parameter.Name] = JsonNode.Parse(parameter.Value.GetRawText());
            }
        }
    }

    private static bool Active(JsonObject policy, string id) => policy["checks"]![id] is not null
        && (id.StartsWith("SYS-", StringComparison.Ordinal) || policy["activeCheckIds"]!.AsArray().Any(x => x!.GetValue<string>() == id));

    public static string Hash(JsonElement configuration) => Convert.ToHexStringLower(
        SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(JsonNode.Parse(configuration.GetRawText()))!.ToJsonString())));

    private static JsonNode? Canonical(JsonNode? node) => node switch
    {
        JsonObject obj => new JsonObject(obj.OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => KeyValuePair.Create(p.Key, Canonical(p.Value)))),
        JsonArray array => new JsonArray(array.Select(Canonical).OrderBy(n => n?.ToJsonString(), StringComparer.Ordinal).ToArray()),
        _ => node?.DeepClone(),
    };
}
