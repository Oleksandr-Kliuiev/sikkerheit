using System.Text.Json;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.Assessment;

/// <summary>macOS facts have their own semantics. Unknown/denied never becomes a healthy result.</summary>
public static class MacRules
{
    public static RuleOutcome Evaluate(RuleInput? input, string id, JsonElement configuration, bool clockInconsistent)
    {
        var check = configuration.GetProperty("checks").GetProperty(id);
        RuleOutcome outcome;
        if (clockInconsistent) outcome = RuleOutcome.Unknown("clock_inconsistent", "win.clock_inconsistent");
        else if (id is "MAC-002" or "MAC-003" or "MAC-004" or "MAC-005" &&
            !check.GetProperty("parameters").GetProperty("required").GetBoolean())
            outcome = RuleOutcome.NotApplicable("win.not_applicable.policy");
        else if (input is null) outcome = RuleOutcome.Unknown("missing_observation", "common.missing_observation");
        else if (input.CollectionStatus != "collected")
            outcome = RuleOutcome.Unknown(input.ReasonCode ?? "temporary_error", "win.unavailable." + (input.ReasonCode ?? "temporary_error"));
        else if (id == "MAC-001")
        {
            var free = input.Evidence!.Value.GetProperty("freeBytes").GetInt64();
            var parameters = check.GetProperty("parameters");
            outcome = free < parameters.GetProperty("criticalFreeBytes").GetInt64() ? RuleOutcome.Fail("critical", "mac.disk.critical")
                : free < parameters.GetProperty("warnFreeBytes").GetInt64() ? RuleOutcome.Fail("warning", "mac.disk.warning")
                : RuleOutcome.Pass("mac.pass");
        }
        else if (id is "MAC-002" or "MAC-003" or "MAC-004" or "MAC-005")
            outcome = !check.GetProperty("parameters").GetProperty("required").GetBoolean()
                ? RuleOutcome.NotApplicable("win.not_applicable.policy")
                : input.Evidence!.Value.GetProperty("enabled").GetBoolean()
                    ? RuleOutcome.Pass("mac.pass") : RuleOutcome.Fail("critical", "mac.disabled");
        else if (id is "MAC-006" or "MAC-011" or "MAC-012" or "MAC-013" or "MAC-014" or "MAC-015" or "MAC-016")
            outcome = DeviceHealthRules.Evaluate(id, input.Evidence!.Value, check.GetProperty("parameters"), input.ObservedAt);
        else if (id == "MAC-009") outcome = PilotExpansionRules.ScreenLock(input.Evidence!.Value, check.GetProperty("parameters"));
        else if (id == "MAC-010") outcome = RuleOutcome.Pass("pilot.updates.receipts");
        else outcome = RuleOutcome.Pass("mac.inventory");
        if (check.GetProperty("assessmentMode").GetString() == "informational" || id is "MAC-007" or "MAC-008" or "MAC-010" or "MAC-016")
            return outcome with { Result = null, Severity = null,
                ReasonCode = outcome.ReasonCode is { } reason && Catalog.InformationalReasons.Contains(reason) ? reason : null };
        return outcome;
    }
}
