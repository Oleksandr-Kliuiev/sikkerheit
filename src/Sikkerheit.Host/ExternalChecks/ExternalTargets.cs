using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Sikkerheit.Host.ExternalChecks;

public sealed class ExternalValidationException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

/// <summary>Canonical asset identity. A host is not a URL and conveys no permission to scan its addresses.</summary>
public sealed record ExternalTarget(string Kind, string Host, string? Service, int? Port)
{
    private static readonly HashSet<string> Services = ["http", "https", "tls", "smtp_starttls", "imap_starttls", "ssh"];

    public static ExternalTarget Create(string kind, string host, string? service, int? port)
    {
        if (kind is not ("domain" or "service") || string.IsNullOrEmpty(host) || host.Length > 1024
            || host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            throw new ExternalValidationException("invalid_target");
        if (kind == "domain" && (service is not null || port is not null)
            || kind == "service" && (service is null || !Services.Contains(service) || port is null or < 1 or > 65535))
            throw new ExternalValidationException("invalid_target");

        string canonical;
        if (IPAddress.TryParse(host, out var address))
        {
            if (kind != "service" || address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
                throw new ExternalValidationException("invalid_target");
            canonical = address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString();
        }
        else
        {
            if (host.EndsWith('.')) host = host[..^1];
            try { canonical = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host).ToLowerInvariant(); }
            catch (ArgumentException) { throw new ExternalValidationException("invalid_target"); }
            var labels = canonical.Split('.');
            if (canonical.Length > 253 || labels.Length < 2 || labels.Any(label => label.Length is < 1 or > 63
                || label[0] == '-' || label[^1] == '-'
                || label.Any(c => c is not (>= 'a' and <= 'z') and not (>= '0' and <= '9') and not '-'))
                || labels[^1].All(c => c is >= '0' and <= '9'))
                throw new ExternalValidationException("invalid_target");
        }
        return new ExternalTarget(kind, canonical, service, port);
    }
}

/// <summary>Conservative external-runner boundary. Internal scopes require a separate explicit policy.</summary>
public static class ExternalNetwork
{
    public static bool IsPublicUnicast(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var a = bytes[0]; var b = bytes[1]; var c = bytes[2];
            return !(a is 0 or 10 or 127 || a >= 224
                || a == 100 && b is >= 64 and <= 127
                || a == 169 && b == 254 || a == 172 && b is >= 16 and <= 31
                || a == 192 && (b == 168 || b == 0 && c is 0 or 2 || b == 88 && c == 99)
                || a == 198 && (b is 18 or 19 || b == 51 && c == 100)
                || a == 203 && b == 0 && c == 113);
        }
        if (address.AddressFamily != AddressFamily.InterNetworkV6 || address.ScopeId != 0) return false;
        // Only global unicast 2000::/3; exclude documentation, protocol assignments, Teredo and 6to4.
        return (bytes[0] & 0xe0) == 0x20
            && !(bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] <= 1)
            && !(bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8)
            && !(bytes[0] == 0x20 && bytes[1] == 0x02)
            && !(bytes[0] == 0x3f && bytes[1] == 0xff && (bytes[2] & 0xf0) == 0);
    }

    public static IReadOnlyList<IPAddress> PinPublicAddresses(IEnumerable<IPAddress> addresses)
    {
        var values = addresses.Select(a => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).Distinct().Take(17).ToArray();
        if (values.Length is 0 or > 16 || values.Any(a => !IsPublicUnicast(a)))
            throw new ExternalValidationException("destination_outside_scope");
        return Array.AsReadOnly(values);
    }

    public static void RequirePinnedAddress(IPAddress connected, IReadOnlyList<IPAddress> pinned)
    {
        if (connected.IsIPv4MappedToIPv6) connected = connected.MapToIPv4();
        if (!IsPublicUnicast(connected) || !pinned.Contains(connected))
            throw new ExternalValidationException("destination_outside_scope");
    }
}
