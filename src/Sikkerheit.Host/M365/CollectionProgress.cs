using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.M365;

public sealed record CollectionRunProgressDto(string Phase, string? Module, int ModulesTotal);

/// <summary>
/// The progress of a running collection (05 «Подключение M365 и сбор»): collecting with the module read now, or
/// assessing once every module is read; Finished are the modules done so far with their status. Names and statuses of
/// modules only, never observations.
/// </summary>
public sealed record CollectionProgress(string Phase, string? Module, IReadOnlyDictionary<string, string> Finished)
{
    public const string Collecting = "collecting";
    public const string Assessing = "assessing";

    /// <summary>CollectionRun.progress.</summary>
    public string ProgressJson() =>
        JsonSerializer.Serialize(new CollectionRunProgressDto(Phase, Module, Catalog.GraphModules.Count), ApiJson.Options);

    /// <summary>CollectionRun.capabilities while running: each finished module once, in the order of the catalog.</summary>
    public string CapabilitiesJson() =>
        new JsonArray(Catalog.GraphModules.Where(Finished.ContainsKey).Select(m => (JsonNode)new JsonObject
        {
            ["module"] = m, ["status"] = Finished[m],
        }).ToArray()).ToJsonString();
}
