using System.Text.Json.Nodes;
using System.Text;

namespace Sikkerheit.Agent.Collectors;

public interface IWindowsSecurityFactsReader
{
    JsonObject Read(string checkId);
}

/// <summary>Reserve room for the other checks within the 256 KiB scan envelope, including escaped Unicode.</summary>
public static class SoftwareInventoryEvidence
{
    public static JsonObject Create(IEnumerable<JsonObject> products, bool complete)
    {
        var rows = new JsonArray();
        var bytes = 0;
        foreach (var product in products.DistinctBy(p => p.ToJsonString())
            .OrderBy(p => p["name"]!.GetValue<string>(), StringComparer.Ordinal)
            .ThenBy(p => p["version"]!.GetValue<string>(), StringComparer.Ordinal))
        {
            var size = Encoding.UTF8.GetByteCount(product.ToJsonString()) + 1;
            if (rows.Count >= 500 || bytes + size > 64 * 1024) { complete = false; break; }
            rows.Add(product);
            bytes += size;
        }
        return new JsonObject { ["products"] = rows, ["complete"] = complete, ["scope"] = "machine_and_loaded_users" };
    }
}

/// <summary>Closed, read-only security collectors. Decisions and policy thresholds belong to the server.</summary>
public sealed class SecurityFactsCollector : CollectorBase
{
    public static readonly string[] CheckIds = Enumerable.Range(15, 22).Select(n => $"WIN-{n:000}").ToArray();
    private readonly IWindowsSecurityFactsReader _reader;

    private readonly Func<string, CollectionContext, JsonObject>? _events;

    public SecurityFactsCollector(string checkId, IWindowsSecurityFactsReader reader, Func<string, CollectionContext, JsonObject>? events = null) : base(checkId)
    {
        if (!CheckIds.Contains(checkId, StringComparer.Ordinal)) throw new ArgumentException("Unknown collector", nameof(checkId));
        _reader = reader;
        _events = events;
    }

    public override CollectorOutcome Collect(CollectionContext context) => CheckId switch
    {
        "WIN-034" => context.ClockOffsetSeconds is { } seconds
            ? CollectorOutcome.Collected(new() { ["offsetSeconds"] = seconds })
            : CollectorOutcome.Unavailable(ReasonCodes.TemporaryError),
        "WIN-029" or "WIN-030" or "WIN-033" or "WIN-035" when _events is not null => CollectorOutcome.Collected(_events(CheckId, context)),
        _ => CollectorOutcome.Collected(_reader.Read(CheckId)),
    };
}
