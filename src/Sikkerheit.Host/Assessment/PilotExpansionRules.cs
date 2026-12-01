using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

internal static class PilotExpansionRules
{
    public static RuleOutcome Firewall(JsonElement e)
    {
        var inspected = e.GetProperty("rulesInspected").GetInt32();
        var broad = e.GetProperty("broadManagementAllowCount").GetInt32();
        var unresolved = e.GetProperty("unresolvedRuleCount").GetInt32();
        if (broad + unresolved > inspected) return RuleOutcome.Unknown("partial_data", "pilot.incomplete");
        if (broad > 0) return RuleOutcome.Fail("warning", "pilot.firewall.review");
        return !e.GetProperty("complete").GetBoolean() || unresolved != 0
            ? RuleOutcome.Unknown("partial_data", "pilot.incomplete") : RuleOutcome.Pass("pilot.firewall.no_candidates");
    }

    public static RuleOutcome ScreenLock(JsonElement e, JsonElement parameters)
    {
        var required = e.GetProperty("passwordRequired");
        if (required.ValueKind == JsonValueKind.False) return RuleOutcome.Fail("warning", "pilot.lock.disabled");
        var delay = Number(e, "passwordDelaySeconds");
        if (required.ValueKind != JsonValueKind.True || delay is null) return RuleOutcome.Unknown("unmapped_state", "pilot.incomplete");
        if (delay > parameters.GetProperty("maxPasswordDelaySeconds").GetInt32()) return RuleOutcome.Fail("warning", "pilot.lock.delay");
        var display = e.GetProperty("powerProfilesComplete").GetBoolean() ? Number(e, "maxDisplayIdleSeconds") : null;
        var saver = Number(e, "screenSaverIdleSeconds");
        // Either configured trigger suffices. An absent preference is not an explicitly disabled screen saver.
        var positive = new[] { display, saver }.Where(v => v is > 0).ToArray();
        if (positive.Length > 0)
        {
            var seconds = (long)positive.Min()!.Value + delay.Value;
            if (seconds <= parameters.GetProperty("maxLockSeconds").GetInt32()) return RuleOutcome.Pass("pilot.lock.configured");
            if (display is not null && saver is not null) return RuleOutcome.Fail("warning", "pilot.lock.delay");
        }
        else if (display == 0 && saver == 0) return RuleOutcome.Fail("warning", "pilot.lock.disabled");
        return RuleOutcome.Unknown("unmapped_state", "pilot.incomplete");
    }

    private static int? Number(JsonElement e, string field) => e.GetProperty(field) is { ValueKind: JsonValueKind.Number } value
        ? value.GetInt32() : null;
}
