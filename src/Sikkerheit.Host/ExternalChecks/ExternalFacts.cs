using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Closed, minimized adapter facts. Raw DNS records, responses, identifiers and secrets are not accepted.</summary>
internal static class ExternalFacts
{
    private static readonly Dictionary<string, string[]> Checks = new(StringComparer.Ordinal)
    {
        ["checkdmarc"] = ["spf", "dmarc", "dnssec", "mta_sts", "tls_reporting"],
        ["testssl"] = ["certificate_chain", "certificate_hostname", "certificate_expiry", "tls_protocols", "tls_ciphers"],
        ["ssh-audit"] = ["ssh_algorithms"],
    };

    internal static bool IsCheckAllowed(string adapter, string check) => adapter == "nuclei"
        ? IsReference(check) : Checks.TryGetValue(adapter, out var names) && names.Contains(check, StringComparer.Ordinal);

    internal static bool IsReference(string value) => value.Length is >= 1 and <= 128
        && value[0] is >= 'a' and <= 'z'
        && value.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-' or '.' or ':');

    internal static void Validate(string adapter, string check, JsonElement facts)
    {
        if (adapter == "nuclei")
        {
            Closed(facts, "matched", "evidenceKind");
            Boolean(facts, "matched");
            Choice(facts, "evidenceKind", "content", "protocol", "version", "response");
            // "response" is the measured answer without a match; it never accompanies a match or an unknown.
            if (facts.GetProperty("evidenceKind").ValueKind == JsonValueKind.String && facts.GetProperty("evidenceKind").GetString() == "response"
                && facts.GetProperty("matched").ValueKind != JsonValueKind.False)
                throw Invalid();
            return;
        }
        switch (check)
        {
            case "spf":
                ClosedOptional(facts, ["recordPresent", "valid", "lookupCount", "allAction"], "authorization");
                Boolean(facts, "recordPresent"); Boolean(facts, "valid"); Count(facts, "lookupCount", 100);
                Choice(facts, "allAction", "pass", "fail", "softfail", "neutral");
                if (facts.TryGetProperty("authorization", out var authorization) && authorization.ValueKind != JsonValueKind.Null)
                {
                    Closed(authorization, "complete", "ipv4PassPrefixMinimum", "ipv6PassPrefixMinimum");
                    if (authorization.GetProperty("complete").ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid();
                    Count(authorization, "ipv4PassPrefixMinimum", 32); Count(authorization, "ipv6PassPrefixMinimum", 128);
                }
                break;
            case "dmarc":
                ClosedOptional(facts, ["recordPresent", "valid", "policy", "subdomainPolicy"], "legacyPercentage");
                Boolean(facts, "recordPresent"); Boolean(facts, "valid");
                Choice(facts, "policy", "none", "quarantine", "reject");
                Choice(facts, "subdomainPolicy", "none", "quarantine", "reject");
                if (facts.TryGetProperty("legacyPercentage", out var percentage) && percentage.ValueKind != JsonValueKind.Null)
                {
                    Closed(percentage, "valid", "value"); Count(percentage, "value", 100);
                    if (percentage.GetProperty("valid").ValueKind == JsonValueKind.True)
                    {
                        if (percentage.GetProperty("value").ValueKind != JsonValueKind.Number) throw Invalid();
                    }
                    else if (percentage.GetProperty("valid").ValueKind != JsonValueKind.False
                             || percentage.GetProperty("value").ValueKind != JsonValueKind.Null) throw Invalid();
                }
                break;
            case "dnssec":
                Closed(facts, "validated"); Boolean(facts, "validated"); break;
            case "mta_sts":
                Closed(facts, "policyPresent", "valid", "mode");
                Boolean(facts, "policyPresent"); Boolean(facts, "valid"); Choice(facts, "mode", "none", "testing", "enforce");
                break;
            case "tls_reporting":
                Closed(facts, "recordPresent", "valid"); Boolean(facts, "recordPresent"); Boolean(facts, "valid"); break;
            case "certificate_chain":
                Closed(facts, "trusted"); Boolean(facts, "trusted"); break;
            case "certificate_hostname":
                Closed(facts, "matches"); Boolean(facts, "matches"); break;
            case "certificate_expiry":
                Closed(facts, "notAfter");
                if (facts.GetProperty("notAfter").ValueKind != JsonValueKind.Null) Time(facts, "notAfter");
                break;
            case "tls_protocols":
                Closed(facts, "tls10", "tls11", "tls12", "tls13");
                foreach (var key in new[] { "tls10", "tls11", "tls12", "tls13" }) Boolean(facts, key);
                break;
            case "tls_ciphers":
                Closed(facts, "weakCipherCount"); Count(facts, "weakCipherCount", 10000); break;
            case "ssh_algorithms":
                Closed(facts, "weakAlgorithmCount", "hostKeyMinimumBits");
                Count(facts, "weakAlgorithmCount", 1000); Count(facts, "hostKeyMinimumBits", 32768); break;
            default: throw Invalid();
        }
    }

    internal static void Closed(JsonElement value, params string[] keys)
        => ClosedOptional(value, keys);

    private static void ClosedOptional(JsonElement value, string[] required, params string[] optional)
    {
        if (value.ValueKind != JsonValueKind.Object) throw Invalid();
        var names = value.EnumerateObject().Select(p => p.Name).ToArray();
        if (names.Distinct(StringComparer.Ordinal).Count() != names.Length
            || required.Any(name => !names.Contains(name, StringComparer.Ordinal))
            || names.Any(name => !required.Contains(name, StringComparer.Ordinal) && !optional.Contains(name, StringComparer.Ordinal)))
            throw Invalid();
    }

    internal static string Text(JsonElement value, string name)
    {
        if (value.GetProperty(name).ValueKind != JsonValueKind.String) throw Invalid();
        return value.GetProperty(name).GetString()!;
    }

    internal static DateTimeOffset Time(JsonElement value, string name)
    {
        var text = Text(value, name);
        if (text.Length is < 20 or > 27
            || !DateTimeOffset.TryParseExact(text, ["yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFF'Z'"],
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var result))
            throw Invalid();
        return result;
    }

    private static void Boolean(JsonElement value, string name)
    {
        if (value.GetProperty(name).ValueKind is not (JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null))
            throw Invalid();
    }

    private static void Count(JsonElement value, string name, int maximum)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.Null && (item.ValueKind != JsonValueKind.Number
            || !item.TryGetInt32(out var number) || number < 0 || number > maximum)) throw Invalid();
    }

    private static void Choice(JsonElement value, string name, params string[] allowed)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.Null && (item.ValueKind != JsonValueKind.String
            || !allowed.Contains(item.GetString(), StringComparer.Ordinal))) throw Invalid();
    }

    internal static ExternalValidationException Invalid() => new("invalid_report");
}
