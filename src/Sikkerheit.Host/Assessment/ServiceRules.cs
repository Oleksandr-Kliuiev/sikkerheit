using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Qualified facts only. WEB passes only on an answered request without a match; no answer never confirms a fix.</summary>
public static class ServiceRules
{
    public static RuleOutcome Evaluate(RuleInput input, JsonElement check)
    {
        var e = input.Evidence!.Value; var now = input.EvaluatedAt ?? DateTimeOffset.UtcNow;
        if (input.ObservedAt is not { } observed || observed > now ||
            now - observed >= TimeSpan.FromHours(check.GetProperty("freshnessWindowHours").GetInt32())) return Unknown("stale");
        if (e.GetProperty("checkStatus").GetString() != "observed" ||
            e.GetProperty("runState").GetString() is not ("completed" or "partial")) return Unknown("unavailable");
        if (e.GetProperty("sourceKind").GetString() != "managed_runner") return Unknown("unverified_source");
        if (e.GetProperty("receivedAt").ValueKind == JsonValueKind.Null) return Unknown("incomplete");
        var facts = e.GetProperty("facts");
        if (facts.ValueKind != JsonValueKind.Object) return Unknown("incomplete");
        var outcome = input.CheckId switch
        {
            "TLS-001" => Flag(facts, "trusted", "certificate_trust"),
            "TLS-002" => Flag(facts, "matches", "certificate_hostname"),
            "TLS-003" => Expiry(facts, check.GetProperty("parameters"), now),
            "TLS-004" => Protocols(facts),
            "TLS-005" => Count(facts, "weakCipherCount", "weak_ciphers"),
            "SSH-001" => Count(facts, "weakAlgorithmCount", "weak_algorithms"),
            "WEB-001" or "WEB-002" or "WEB-003" => Exposure(facts),
            _ => Unknown("incomplete"),
        };
        return outcome.Result == "pass" && input.RequiredSourceBinding is { } required &&
            e.GetProperty("sourceBinding").GetString() != required ? Unknown("scope_changed") : outcome;
    }

    private static RuleOutcome Flag(JsonElement facts, string key, string failure) => Boolean(facts, key) switch
    { true => Pass(), false => Fail(failure), _ => Unknown("incomplete") };
    private static RuleOutcome Expiry(JsonElement facts, JsonElement parameters, DateTimeOffset now)
    {
        if (facts.GetProperty("notAfter").ValueKind != JsonValueKind.String ||
            !facts.GetProperty("notAfter").TryGetDateTimeOffset(out var expiry)) return Unknown("incomplete");
        return expiry <= now.AddDays(parameters.GetProperty("minimumValidityDays").GetInt32())
            ? Fail("certificate_expiry") : Pass();
    }
    private static RuleOutcome Protocols(JsonElement f)
    {
        if (Boolean(f, "tls10") == true || Boolean(f, "tls11") == true) return Fail("legacy_tls");
        if (Boolean(f, "tls12") == false && Boolean(f, "tls13") == false) return Fail("modern_tls_missing");
        return Boolean(f, "tls10") == false && Boolean(f, "tls11") == false &&
            (Boolean(f, "tls12") == true || Boolean(f, "tls13") == true) ? Pass() : Unknown("incomplete");
    }
    private static RuleOutcome Count(JsonElement f, string key, string failure) => f.GetProperty(key).ValueKind != JsonValueKind.Number
        ? Unknown("incomplete") : f.GetProperty(key).GetInt32() > 0 ? Fail(failure) : Pass();
    private static RuleOutcome Exposure(JsonElement f) => (Boolean(f, "matched"), f.GetProperty("evidenceKind").ValueKind == JsonValueKind.String
        ? f.GetProperty("evidenceKind").GetString() : null) switch
    {
        (true, "content" or "protocol") => Fail("exposure"),
        // The managed adapter measured the service's answer to the template's single request; the marker was absent.
        (false, "response") => Pass(),
        _ => Unknown("web_inconclusive"),
    };
    private static bool? Boolean(JsonElement f, string key) => f.GetProperty(key).ValueKind switch
    { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };
    private static RuleOutcome Pass() => RuleOutcome.Pass("service.pass");
    private static RuleOutcome Fail(string key) => RuleOutcome.Fail("warning", "service." + key);
    private static RuleOutcome Unknown(string key) => RuleOutcome.Unknown("partial_data", "service." + key);
}
