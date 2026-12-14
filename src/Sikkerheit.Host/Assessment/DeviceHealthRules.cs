using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Only explicit observations can confirm a recovery. All times use the observation, including on policy replay.</summary>
internal static class DeviceHealthRules
{
    internal static RuleOutcome Evaluate(string id, JsonElement e, JsonElement p, DateTimeOffset? observed)
    {
        int N(string name) => e.GetProperty(name).GetInt32();
        int Limit(string name) => p.GetProperty(name).GetInt32();
        string? Text(string name) => e.GetProperty(name).GetString();
        bool? Flag(string name) => e.GetProperty(name).ValueKind switch
        {
            JsonValueKind.True => true, JsonValueKind.False => false, _ => null,
        };
        DateTimeOffset? At(string name) => e.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            && value.TryGetDateTimeOffset(out var when) ? when : null;
        RuleOutcome Fail(int count = 0, int limit = 0, string? item = null, string severity = "warning") =>
            RuleOutcome.Fail(severity, "health." + id, new Dictionary<string, string>
            {
                ["count"] = count.ToString(CultureInfo.InvariantCulture), ["limit"] = limit.ToString(CultureInfo.InvariantCulture),
                ["item"] = item ?? "",
            });
        RuleOutcome Threshold(int count) => count >= Limit("threshold") ? Fail(count, Limit("threshold")) : Pass();
        RuleOutcome Age(DateTimeOffset? at)
        {
            if (observed is null || at is null) return Unknown();
            if (at > observed) return InvalidTime();
            var days = (observed.Value - at.Value).TotalDays;
            return days > Limit("maxDays") ? Fail((int)Math.Floor(days), Limit("maxDays")) : Pass();
        }

        switch (id)
        {
            case "WIN-026" or "MAC-011":
                return Text("status") switch
                {
                    "healthy" => Pass(), "warning" => Fail(), "failed" => Fail(severity: "critical"), _ => Unknown(),
                };
            case "WIN-027" or "MAC-012":
                if (Flag("present") == false) return RuleOutcome.NotApplicable("health.noBattery");
                if (e.GetProperty("capacityPercent").ValueKind != JsonValueKind.Number) return Unknown();
                return N("capacityPercent") < Limit("minimumPercent") ? Fail(N("capacityPercent"), Limit("minimumPercent")) : Pass();
            case "WIN-028":
                if (Flag("enabled") == false) return RuleOutcome.NotApplicable("health.noDefender");
                return Flag("enabled") == true ? Age(At("lastScanAt")) : Unknown();
            case "WIN-029":
                if (At("lastAttemptAt") is not { } attempt || observed is null) return Unknown();
                if (attempt > observed) return InvalidTime();
                if (N("consecutiveFailures") >= Limit("threshold") && e.TryGetProperty("lastFailedUpdate", out var kb)
                    && kb.ValueKind == JsonValueKind.String && e.TryGetProperty("sameUpdateFailures", out var retries)
                    && retries.GetInt32() > 0 && retries.GetInt32() <= N("consecutiveFailures"))
                    return RuleOutcome.Fail("warning", "health.updateRetries", new Dictionary<string, string>
                    {
                        ["item"] = kb.GetString()!, ["count"] = N("consecutiveFailures").ToString(CultureInfo.InvariantCulture),
                        ["retries"] = retries.GetInt32().ToString(CultureInfo.InvariantCulture),
                    });
                return Threshold(N("consecutiveFailures"));
            case "WIN-030" or "WIN-035":
                return Threshold(N("count"));
            case "WIN-031":
                var stopped = e.GetProperty("stopped").EnumerateArray().Select(s => s.GetString()).ToArray();
                if (N("checked") == 0 || N("checked") < stopped.Length) return Unknown();
                return stopped.Length > 0 ? Fail(item: string.Join(", ", stopped)) : Pass();
            case "WIN-032":
                if (N("checked") == 0) return RuleOutcome.NotApplicable("health.noCert");
                if (At("earliestExpiry") is not { } expiry || observed is null) return Unknown();
                var horizon = observed.Value.AddDays(Limit("warnDays"));
                if (e.TryGetProperty("boundCount", out var bound))
                {
                    var used = At("boundExpiry");
                    if (bound.GetInt32() > N("checked") || (bound.GetInt32() > 0) != (used is not null) || used < expiry)
                        return Unknown();
                    if (used is not null && used <= horizon)
                        return RuleOutcome.Fail("warning", "health.boundExpiry", DateArgs(used.Value));
                    if (expiry <= horizon)
                        return RuleOutcome.Unknown("unmapped_state", "health.unconfirmedExpiry", DateArgs(expiry));
                }
                return expiry <= horizon ? Fail(item: expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)) : Pass();
            case "WIN-033" or "MAC-013":
                if (Flag("configured") == false) return RuleOutcome.NotApplicable("health.noBackup");
                if (observed is null || Flag("configured") != true)
                    return RuleOutcome.Unknown("unmapped_state", "health.backupHistory");
                var success = At("lastSuccessAt");
                var failed = At("lastFailureAt");
                if (success > observed || failed > observed) return InvalidTime();
                if (failed is not null && (success is null || failed >= success))
                    return RuleOutcome.Fail("warning", "health.backupFailed");
                if (id == "MAC-013" && e.TryGetProperty("destinations", out var destinations))
                {
                    if (!e.TryGetProperty("withoutSnapshot", out var missing) || !e.TryGetProperty("oldestSuccessAt", out _)
                        || destinations.GetInt32() < 1 || missing.GetInt32() > destinations.GetInt32()) return Unknown();
                    var oldest = At("oldestSuccessAt");
                    if (oldest > success || oldest > observed) return InvalidTime();
                    if (oldest is not null && observed.Value - oldest > TimeSpan.FromDays(Limit("maxDays")))
                        return RuleOutcome.Fail("warning", "health.oldDestination", DateArgs(oldest.Value));
                    if (missing.GetInt32() > 0 || oldest is null || success is null)
                        return RuleOutcome.Unknown("unmapped_state", "health.missingDestination");
                }
                return Age(success);
            case "WIN-034":
                return N("offsetSeconds") > Limit("maxSeconds") ? Fail(N("offsetSeconds"), Limit("maxSeconds")) : Pass();
            case "MAC-006":
                if (Flag("automaticCheckEnabled") == false || Flag("criticalUpdateInstallEnabled") == false) return Fail();
                return Flag("automaticCheckEnabled") == true && Flag("criticalUpdateInstallEnabled") == true ? Pass() : Unknown();
            case "MAC-014":
                return Applications(e, p);
            case "MAC-015":
                if (observed is null || At("lastCheckedAt") is not { } last) return Unknown();
                if (last > observed) return InvalidTime();
                if (observed.Value - last > TimeSpan.FromDays(Limit("maxDays")))
                    return RuleOutcome.Unknown("unmapped_state", "health.oldCatalog");
                if (e.GetProperty("availableUpdates").ValueKind != JsonValueKind.Number) return Unknown();
                return N("availableUpdates") > 0 ? Fail(N("availableUpdates")) : Pass();
            case "WIN-036" or "MAC-016":
                return RuleOutcome.Pass("health.inventory");
            default: return Unknown();
        }
    }

    internal static int? CompareVersions(string? installed, string minimum)
    {
        static int[]? Read(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var pieces = value.Split('.');
            if (pieces.Length > 8) return null;
            var result = new int[8];
            for (var i = 0; i < pieces.Length; i++)
                if (!int.TryParse(pieces[i], NumberStyles.None, CultureInfo.InvariantCulture, out result[i])) return null;
            return result;
        }
        return Read(installed) is { } left && Read(minimum) is { } right ? left.AsSpan().SequenceCompareTo(right) : null;
    }

    private static RuleOutcome Applications(JsonElement e, JsonElement p)
    {
        var targets = p.GetProperty("minimumVersions").EnumerateArray().ToArray();
        if (targets.Length == 0) return RuleOutcome.NotApplicable("health.noTargets");
        var partial = !e.GetProperty("complete").GetBoolean();
        var matched = false;
        foreach (var product in e.GetProperty("products").EnumerateArray())
        {
            var id = product.GetProperty("bundleId").GetString();
            foreach (var target in targets.Where(t => string.Equals(t.GetProperty("bundleId").GetString(), id, StringComparison.OrdinalIgnoreCase)))
            {
                matched = true;
                var version = product.GetProperty("version").GetString();
                var minimum = target.GetProperty("minimumVersion").GetString()!;
                var cmp = CompareVersions(version, minimum);
                if (cmp is null) partial = true;
                if (cmp < 0)
                    return RuleOutcome.Fail("warning", "health.MAC-014", new Dictionary<string, string>
                    {
                        ["item"] = product.GetProperty("name").GetString()!, ["installed"] = version!, ["target"] = minimum,
                    });
            }
        }
        return partial ? Unknown() : matched ? Pass() : RuleOutcome.NotApplicable("health.noMatchingApps");
    }

    private static Dictionary<string, string> DateArgs(DateTimeOffset at) =>
        new() { ["item"] = at.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) };

    private static RuleOutcome Pass() => RuleOutcome.Pass("health.ok");
    private static RuleOutcome InvalidTime() => RuleOutcome.Unknown("evidence_time_invalid", "win.evidence_time_invalid");
    private static RuleOutcome Unknown() => RuleOutcome.Unknown("unmapped_state", "health.unknown");
}
