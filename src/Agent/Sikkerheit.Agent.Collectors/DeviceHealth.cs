using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors;

/// <summary>Shared, bounded facts. Device identifiers, paths and raw logs never belong to these observations.</summary>
internal static class DeviceHealth
{
    public static string? Label(string? value, int max)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > max ||
            value.Any(c => char.IsControl(c) || c is '<' or '>' or '/' or '\\' or >= '\u200b' and <= '\u200f'
                or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')) return null;
        return value;
    }

    public static JsonObject Battery(bool present, int? percent) => new()
    {
        ["present"] = present, ["capacityPercent"] = present && percent is >= 0 and <= 100 ? percent : null,
    };

    public static int? Capacity(long? full, long? design) =>
        full is > 0 && design is > 0 && full <= design * 1.2 ? (int)Math.Min(100, full.Value * 100.0 / design.Value) : null;

    public static JsonObject Hardware(long bytes, int processors, string? model)
    {
        if (bytes < 1048576 || bytes / 1048576 > 1073741824 || processors is < 1 or > 4096)
            throw new CollectorException(ReasonCodes.Unsupported, "Invalid hardware totals");
        return new() { ["memoryMiB"] = bytes / 1048576, ["logicalCpus"] = processors, ["model"] = Label(model, 96) };
    }
}
