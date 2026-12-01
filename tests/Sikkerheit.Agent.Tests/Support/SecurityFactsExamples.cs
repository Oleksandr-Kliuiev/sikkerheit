using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;

namespace Sikkerheit.Agent.Tests;

internal sealed class SecurityFactsExamples : IWindowsSecurityFactsReader
{
    private static readonly Dictionary<string, JsonObject> Examples = Load();

    public JsonObject Read(string checkId) => (JsonObject)Examples[checkId].DeepClone();

    private static Dictionary<string, JsonObject> Load()
    {
        using var stream = typeof(SecurityFactsExamples).Assembly.GetManifestResourceStream("SecurityExpansionExample.json")!;
        using var reader = new StreamReader(stream);
        var document = JsonNode.Parse(reader.ReadToEnd())!;
        return document["observations"]!.AsArray().ToDictionary(n => n!["checkId"]!.GetValue<string>(),
            n => (JsonObject)n!["evidence"]!.DeepClone());
    }
}
