using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Sikkerheit.Agent.Collectors.Mapping;

namespace Sikkerheit.Agent.Collectors.MacOS;

internal static class MacHealth
{
    private static XElement Plist(MacCommandResult result)
    {
        if (result.ExitCode != 0) throw new CollectorException(ReasonCodes.PermissionDenied, "Cannot read system preferences");
        using var input = XmlReader.Create(new StringReader(result.Output),
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 65536 });
        var dict = XDocument.Load(input).Root?.Element("dict");
        return dict ?? throw new CollectorException(ReasonCodes.Unsupported, "Invalid system preferences");
    }

    private static XElement? Field(XElement dictionary, string name)
    {
        var key = dictionary.Elements("key").FirstOrDefault(e => e.Value == name);
        return key?.ElementsAfterSelf().FirstOrDefault();
    }

    private static DateTimeOffset? Date(XElement? element) =>
        element?.Name == "date" && DateTimeOffset.TryParse(element.Value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) ? date : null;

    public static CollectorOutcome Storage(MacCommandResult result)
    {
        var plist = Plist(result);
        var stores = Field(plist, "APFSPhysicalStores")?.Elements("dict").Count() ?? 0;
        var status = Field(plist, "SMARTStatus")?.Value switch
        {
            "Verified" => "healthy", "Failing" or "Failed" => "failed", _ => "unknown",
        };
        // A status of the mounted root is not proof for all the devices of a multi-store APFS volume.
        if (stores > 1024) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        if (stores > 1 && status == "healthy") status = "unknown";
        return CollectorOutcome.Collected(new() { ["status"] = status, ["drives"] = Math.Max(stores, 1) });
    }

    public static CollectorOutcome Battery(MacCommandResult result)
    {
        if (result.ExitCode != 0) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        using var json = JsonDocument.Parse(result.Output);
        if (!json.RootElement.TryGetProperty("SPPowerDataType", out var items) || items.ValueKind != JsonValueKind.Array ||
            items.GetArrayLength() == 0) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        foreach (var item in items.EnumerateArray())
        {
            if (item.TryGetProperty("sppower_battery_health_info", out var health))
            {
                var capacity = health.TryGetProperty("sppower_battery_health_maximum_capacity", out var max)
                    && max.ValueKind == JsonValueKind.String ? max.GetString()?.TrimEnd('%').Trim() : null;
                return CollectorOutcome.Collected(DeviceHealth.Battery(true,
                    int.TryParse(capacity, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null));
            }
            if (item.TryGetProperty("_name", out var name) && name.GetString() is "sppower_battery_data" or "spbattery_information")
                return CollectorOutcome.Collected(DeviceHealth.Battery(true, null));
        }
        return CollectorOutcome.Collected(DeviceHealth.Battery(false, null));
    }

    /// <summary>
    /// The Time Machine preferences are protected by privacy controls (TCC): a daemon without Full Disk Access is denied.
    /// tmutil still answers whether any destination exists, so a Mac without backups reports that instead of a read error.
    /// With a destination the snapshot dates stay unreadable, and the denial is reported as before.
    /// </summary>
    public static CollectorOutcome Backups(MacCommandResult result, Func<MacCommandResult>? destinationInfo = null)
    {
        if (result.ExitCode != 0 && destinationInfo is not null && NoDestinations(destinationInfo()))
            return CollectorOutcome.Collected(new()
            {
                ["configured"] = false, ["lastSuccessAt"] = null, ["lastFailureAt"] = null,
                ["destinations"] = 0, ["withoutSnapshot"] = 0, ["oldestSuccessAt"] = null,
            });
        var destinations = Field(Plist(result), "Destinations");
        if (destinations?.Name != "array") return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var configured = destinations.Elements("dict").ToList();
        var dates = configured.Select(d => (Field(d, "SnapshotDates")?.Elements("date") ?? [])
            .Select(Date).Max()).ToList();
        if (dates.Count > 1000000 || dates.Count != destinations.Elements().Count())
            return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        return CollectorOutcome.Collected(new()
        {
            ["configured"] = dates.Count > 0, ["lastSuccessAt"] = Iso.FormatOrNull(dates.Max()), ["lastFailureAt"] = null,
            ["destinations"] = dates.Count, ["withoutSnapshot"] = dates.Count(d => d is null),
            ["oldestSuccessAt"] = Iso.FormatOrNull(dates.Min()),
        });
    }

    private static bool NoDestinations(MacCommandResult info)
    {
        if (info.ExitCode != 0) return false;
        XElement plist;
        try { plist = Plist(info); }
        catch (Exception exception) when (exception is CollectorException or XmlException) { return false; }
        // Any key other than an empty destination list is not proof that nothing is configured.
        var keys = plist.Elements("key").Select(k => k.Value).ToArray();
        return keys.Length == 0 || (keys is ["Destinations"] && Field(plist, "Destinations") is { Name.LocalName: "array" } list
            && !list.Elements().Any());
    }

    public static CollectorOutcome Updates(MacCommandResult result)
    {
        var prefs = Plist(result);
        var last = Date(Field(prefs, "LastSuccessfulDate"));
        var count = Field(prefs, "LastRecommendedUpdatesAvailable");
        int? available = count?.Name == "integer" && int.TryParse(count.Value, NumberStyles.None, CultureInfo.InvariantCulture,
            out var total) && total is >= 0 and <= 1000000 ? total : null;
        return CollectorOutcome.Collected(new() { ["lastCheckedAt"] = Iso.FormatOrNull(last), ["availableUpdates"] = available });
    }

    public static CollectorOutcome Hardware(IMacCommands commands, CancellationToken ct)
    {
        string Read(string key)
        {
            var value = commands.Run("/usr/sbin/sysctl", ct, "-n", key);
            if (value.ExitCode != 0) throw new CollectorException(ReasonCodes.Unsupported, "Hardware data unavailable");
            return value.Output;
        }
        return CollectorOutcome.Collected(DeviceHealth.Hardware(long.Parse(Read("hw.memsize"), CultureInfo.InvariantCulture),
            int.Parse(Read("hw.logicalcpu"), CultureInfo.InvariantCulture), Read("hw.model")));
    }
}
