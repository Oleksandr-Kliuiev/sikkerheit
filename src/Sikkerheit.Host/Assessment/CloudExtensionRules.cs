using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

internal static class CloudExtensionRules
{
    public static RuleOutcome Evaluate(RuleInput input, JsonElement p)
    {
        var e = input.Evidence!.Value;
        var now = input.ObservedAt!.Value;
        if (input.CheckId == "M365-010")
        {
            var created = e.GetProperty("createdAt").GetDateTimeOffset();
            var score = e.GetProperty("currentScore").GetDouble();
            var max = e.GetProperty("maxScore").GetDouble();
            if (created > now || now - created > TimeSpan.FromHours(p.GetProperty("maxScoreAgeHours").GetInt32())
                || max <= 0 || score < 0 || score > max) return Unknown();
            return score * 100 / max < p.GetProperty("minimumPercent").GetInt32() ? Fail() : Pass();
        }
        var devices = e.GetProperty("devices").EnumerateArray().ToArray();
        var unknown = !e.GetProperty("complete").GetBoolean() || devices.Length == 0;
        var failed = false;
        var intune = input.CheckId == "M365-008";
        var age = p.GetProperty(intune ? "maxSyncAgeHours" : "maxSeenAgeHours").GetInt32();
        foreach (var device in devices)
        {
            var date = device.GetProperty("lastSeenAt");
            if (date.ValueKind != JsonValueKind.String || date.GetDateTimeOffset() > now) { unknown = true; continue; }
            if (now - date.GetDateTimeOffset() > TimeSpan.FromHours(age)) { unknown = true; continue; }
            if (intune)
            {
                var state = device.GetProperty("complianceState").GetString();
                if (state is "noncompliant" or "error" or "conflict") failed = true;
                else if (state != "compliant") unknown = true;
                if (p.GetProperty("requireEncryption").GetBoolean())
                {
                    if (device.GetProperty("encrypted").ValueKind == JsonValueKind.False) failed = true;
                    else if (device.GetProperty("encrypted").ValueKind != JsonValueKind.True) unknown = true;
                }
            }
            else
            {
                var risk = device.GetProperty("risk").GetString();
                var health = device.GetProperty("health").GetString();
                if (health is "inactive" or "impaired" || device.GetProperty("onboarded").ValueKind == JsonValueKind.False
                    || risk == "high" || risk == "medium" && p.GetProperty("failOnMediumRisk").GetBoolean()) failed = true;
                if (health == "unknown" || risk == "unknown" || device.GetProperty("onboarded").ValueKind == JsonValueKind.Null) unknown = true;
            }
        }
        if (!intune)
        {
            var expected = p.GetProperty("expectedEntraDeviceIds").EnumerateArray().Select(v => v.GetString()!).ToArray();
            var actual = devices.Select(d => d.GetProperty("entraDeviceId").GetString()).Where(id => id is not null)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            // An empty observed fleet cannot prove onboarding coverage; require explicitly mapped expected identities.
            if (expected.Length == 0 || expected.Any(id => !actual.Contains(id))) unknown = true;
        }
        return failed ? Fail(intune ? "warning" : "critical") : unknown ? Unknown() : Pass();
    }

    private static RuleOutcome Pass() => RuleOutcome.Pass("cloud.pass");
    private static RuleOutcome Fail(string severity = "warning") => RuleOutcome.Fail(severity, "cloud.fail");
    private static RuleOutcome Unknown() => RuleOutcome.Unknown("partial_data", "cloud.unknown");
}
