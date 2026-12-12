using System.Text.Json.Nodes;
using Sikkerheit.Contracts;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Entirely artificial Windows facts, also consumable as a standalone JSON dataset.</summary>
public static class SyntheticWindowsData
{
    public static JsonObject Load()
    {
        using var stream = typeof(SyntheticWindowsData).Assembly.GetManifestResourceStream("SyntheticWindowsDataset.json")!;
        using var reader = new StreamReader(stream);
        return JsonNode.Parse(reader.ReadToEnd())!.AsObject();
    }

    public static void Configure(JsonObject configuration, bool assessed)
    {
        configuration["activeCheckIds"] = new JsonArray(AgentPlatforms.Checks("windows").Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
        foreach (var id in AgentPlatforms.Checks("windows"))
            configuration["checks"]![id]!["assessmentMode"] = assessed && !Catalog.AlwaysInformational.Contains(id) ? "assessed" : "informational";
        configuration["checks"]!["WIN-003"]!["parameters"]!["defenderApproved"] = true;
        configuration["checks"]!["WIN-010"]!["parameters"]!["expectedTenantId"] = "22222222-2222-4222-8222-222222222222";
        configuration["checks"]!["WIN-016"]!["parameters"]!["catalog"] = Load()["softwareCatalog"]!.DeepClone();
    }

    public static JsonObject Batch(FakeAgent agent, string scenario, int policyVersion = 2, DateTimeOffset? completedAt = null)
    {
        var batch = agent.Batch(completedAt, policyVersion: policyVersion);
        var rows = Load()["scenarios"]![scenario]!["observations"]!.DeepClone().AsArray();
        foreach (var row in rows) row!["observedAt"] = batch["completedAt"]!.DeepClone();
        batch["observations"] = rows;
        return batch;
    }
}
