using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Independent DNS posture from a qualified managed snapshot. DKIM and mail delivery are not tested.</summary>
public static class DomainRules
{
    public static RuleOutcome Evaluate(RuleInput input, JsonElement check)
    {
        var evidence = input.Evidence!.Value;
        var now = input.EvaluatedAt ?? DateTimeOffset.UtcNow;
        if (input.ObservedAt is not { } observed || observed > now ||
            now - observed >= TimeSpan.FromHours(check.GetProperty("freshnessWindowHours").GetInt32()))
            return Unknown("stale");
        if (evidence.GetProperty("checkStatus").GetString() != "observed" ||
            evidence.GetProperty("runState").GetString() is not ("completed" or "partial")) return Unknown("unavailable");
        if (evidence.GetProperty("sourceKind").GetString() != "managed_runner") return Unknown("unverified_source");
        if (evidence.GetProperty("receivedAt").ValueKind == JsonValueKind.Null) return Unknown("incomplete");
        var facts = evidence.GetProperty("facts");
        if (facts.ValueKind != JsonValueKind.Object) return Unknown("incomplete");
        var parameters = check.GetProperty("parameters");
        var outcome = input.CheckId switch
        {
            "DNS-001" => Spf(facts, parameters),
            "DNS-002" => Dmarc(facts, parameters),
            "DNS-003" => MtaSts(facts),
            "DNS-004" => Flag(facts, "recordPresent", "valid"),
            "DNS-005" => Flag(facts, "validated"),
            _ => Unknown("unavailable"),
        };
        return outcome.Result == "pass" && input.RequiredSourceBinding is { } required &&
               evidence.GetProperty("sourceBinding").GetString() != required ? Unknown("scope_changed") : outcome;
    }

    private static RuleOutcome Spf(JsonElement facts, JsonElement parameters)
    {
        if (Boolean(facts, "recordPresent") == false || Boolean(facts, "valid") == false) return Fail("spf_invalid");
        var action = facts.GetProperty("allAction").GetString();
        if (action is "pass" or "neutral" || action == "softfail" && parameters.GetProperty("requireHardFail").GetBoolean())
            return Fail("spf_fallback");
        var lookups = Number(facts, "lookupCount");
        if (lookups > 10) return Fail("spf_invalid");
        if (!facts.TryGetProperty("authorization", out var authorization) || authorization.ValueKind != JsonValueKind.Object)
            return Unknown("incomplete");
        if (Number(authorization, "ipv4PassPrefixMinimum") is { } ipv4 && ipv4 < parameters.GetProperty("minimumIpv4PrefixLength").GetInt32() ||
            Number(authorization, "ipv6PassPrefixMinimum") is { } ipv6 && ipv6 < parameters.GetProperty("minimumIpv6PrefixLength").GetInt32())
            return Fail("spf_broad");
        return Boolean(facts, "recordPresent") == true && Boolean(facts, "valid") == true &&
               action is "fail" or "softfail" && lookups is not null && Boolean(authorization, "complete") == true
            ? Pass() : Unknown("incomplete");
    }

    private static RuleOutcome Dmarc(JsonElement facts, JsonElement parameters)
    {
        if (Boolean(facts, "recordPresent") == false || Boolean(facts, "valid") == false) return Fail("dmarc_policy");
        var policy = facts.GetProperty("policy").GetString();
        if (policy == "none" || policy == "quarantine" && parameters.GetProperty("requireReject").GetBoolean()) return Fail("dmarc_policy");
        if (!facts.TryGetProperty("legacyPercentage", out var percentage) || percentage.ValueKind != JsonValueKind.Object)
            return Unknown("incomplete");
        if (Boolean(percentage, "valid") == false || Number(percentage, "value") < parameters.GetProperty("minimumLegacyPercentage").GetInt32())
            return Fail("dmarc_sampling");
        return Boolean(facts, "recordPresent") == true && Boolean(facts, "valid") == true &&
               policy is "quarantine" or "reject" && Boolean(percentage, "valid") == true && Number(percentage, "value") is not null
            ? Pass() : Unknown("incomplete");
    }

    private static RuleOutcome MtaSts(JsonElement facts)
    {
        if (Boolean(facts, "policyPresent") == false || Boolean(facts, "valid") == false ||
            facts.GetProperty("mode").GetString() is "none" or "testing") return Fail("mta_sts");
        return Boolean(facts, "policyPresent") == true && Boolean(facts, "valid") == true &&
               facts.GetProperty("mode").GetString() == "enforce" ? Pass() : Unknown("incomplete");
    }

    private static RuleOutcome Flag(JsonElement facts, params string[] keys) => keys.Any(key => Boolean(facts, key) == false)
        ? Fail("configuration") : keys.All(key => Boolean(facts, key) == true) ? Pass() : Unknown("incomplete");
    private static bool? Boolean(JsonElement value, string key) => value.GetProperty(key).ValueKind switch
    { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };
    private static int? Number(JsonElement value, string key) => value.GetProperty(key).ValueKind == JsonValueKind.Number
        ? value.GetProperty(key).GetInt32() : null;
    private static RuleOutcome Pass() => RuleOutcome.Pass("domain.pass");
    private static RuleOutcome Fail(string key) => RuleOutcome.Fail("warning", "domain." + key);
    private static RuleOutcome Unknown(string key) => RuleOutcome.Unknown("partial_data", "domain." + key);
}
