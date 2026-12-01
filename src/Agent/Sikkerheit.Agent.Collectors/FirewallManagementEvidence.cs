using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors;

/// <summary>Network-scope candidates, not a reachability test or a simulation of firewall precedence.</summary>
public static class FirewallManagementEvidence
{
    private static readonly int[] ManagementPorts = [445, 3389, 5985, 5986];

    public static JsonObject Summarize(JsonElement snapshot)
    {
        var rows = snapshot.GetProperty("rules").EnumerateArray().ToArray();
        if (rows.Length > 2000) throw new CollectorException(ReasonCodes.Unsupported, "Firewall rule limit exceeded");
        var broad = 0; var unresolved = 0;
        foreach (var row in rows)
        {
            var profile = row.GetProperty("profiles").GetInt32();
            var protocol = row.GetProperty("protocol").GetString();
            if (profile is < 0 or > 7 || protocol is null) { unresolved++; continue; }
            if (profile != 0 && (profile & 4) == 0) continue;
            if (protocol is "UDP" or "17" or "ICMPv4" or "ICMPv6" or "1" or "58") continue;
            if (protocol is not ("TCP" or "6" or "Any" or "256")) { unresolved++; continue; }
            var ports = Any(row.GetProperty("ports"), Port);
            var addresses = Any(row.GetProperty("addresses"), Address);
            if (ports == true && addresses == true) broad++;
            else if (ports != false && addresses != false || !row.GetProperty("filtersComplete").GetBoolean()) unresolved++;
        }
        return new JsonObject { ["scope"] = "active_store", ["rulesInspected"] = rows.Length,
            ["broadManagementAllowCount"] = broad, ["unresolvedRuleCount"] = unresolved,
            ["complete"] = snapshot.GetProperty("complete").GetBoolean() };
    }

    private static bool? Any(JsonElement values, Func<string, bool?> classify)
    {
        if (values.ValueKind != JsonValueKind.Array || values.GetArrayLength() is 0 or > 128) return null;
        var unknown = false;
        foreach (var value in values.EnumerateArray())
        {
            var result = value.ValueKind == JsonValueKind.String ? classify(value.GetString()!) : null;
            if (result == true) return true;
            unknown |= result is null;
        }
        return unknown ? null : false;
    }

    private static bool? Port(string text)
    {
        if (text == "Any") return true;
        var parts = text.Split('-');
        if (parts.Length is < 1 or > 2 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var lo)
            || lo is < 0 or > 65535) return null;
        var hi = lo;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi) || hi < lo || hi > 65535)) return null;
        return ManagementPorts.Any(port => port >= lo && port <= hi);
    }

    private static bool? Address(string text)
    {
        if (text is "Any" or "0.0.0.0/0" or "::/0" or "0.0.0.0-255.255.255.255") return true;
        if (text is "LocalSubnet" or "LocalSubnet4" or "LocalSubnet6" or "DNS" or "DHCP" or "WINS" or "DefaultGateway") return false;
        var parts = text.Split('/');
        if (parts.Length == 1 && IPAddress.TryParse(text, out _)) return false;
        if (parts.Length == 2 && IPAddress.TryParse(parts[0], out var address)
            && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)
            && prefix >= 0 && prefix <= address.GetAddressBytes().Length * 8) return prefix == 0;
        // Dynamic targets, masks and ranges not interpreted by this version remain unknown.
        return null;
    }
}
