using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors.Linux;

internal static class LinuxStorageFacts
{
    internal static CollectorOutcome Encryption(LinuxCommandResult result)
    {
        if (result.ExitCode != 0) return LinuxCollectors.Unavailable(result);
        using var document = JsonDocument.Parse(result.Output, new JsonDocumentOptions { MaxDepth = 32 });
        var roots = new List<string>();
        void Visit(JsonElement node, string technology)
        {
            var type = node.GetProperty("type").GetString();
            var fs = node.GetProperty("fstype").GetString();
            if (fs == "crypto_LUKS") technology = "luks";
            else if (type == "crypt" && technology == "none") technology = "dm_crypt";
            if (node.TryGetProperty("mountpoints", out var mounts) && mounts.ValueKind == JsonValueKind.Array
                && mounts.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == "/"))
            {
                if (fs is not ("ext4" or "ext3" or "xfs" or "btrfs" or "f2fs")) return;
                roots.Add(technology);
            }
            if (node.TryGetProperty("children", out var children)) foreach (var child in children.EnumerateArray()) Visit(child, technology);
        }
        foreach (var item in document.RootElement.GetProperty("blockdevices").EnumerateArray()) Visit(item, "none");
        if (roots.Count == 0 || roots.Distinct(StringComparer.Ordinal).Count() != 1)
            return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new JsonObject { ["enabled"] = roots[0] != "none",
            ["coverage"] = "root_volume_only", ["technology"] = roots[0] });
    }
}
