using System.Text.Json;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.Assessment;

public static class LinuxRules
{
    public static RuleOutcome Evaluate(RuleInput? input, string id, JsonElement configuration, bool clockInconsistent)
    {
        var check = configuration.GetProperty("checks").GetProperty(id);
        RuleOutcome result;
        if (clockInconsistent) result = RuleOutcome.Unknown("clock_inconsistent", "win.clock_inconsistent");
        else if (id is "LIN-002" or "LIN-007" or "LIN-008" && !check.GetProperty("parameters").GetProperty("required").GetBoolean())
            result = RuleOutcome.NotApplicable("win.not_applicable.policy");
        else if (input is null) result = RuleOutcome.Unknown("missing_observation", "common.missing_observation");
        else if (input.CollectionStatus != "collected")
            result = RuleOutcome.Unknown(input.ReasonCode ?? "temporary_error", "linux.unavailable." + (input.ReasonCode ?? "temporary_error"));
        else if (id == "LIN-001")
        {
            var free = input.Evidence!.Value.GetProperty("freeBytes").GetInt64(); var p = check.GetProperty("parameters");
            result = free < p.GetProperty("criticalFreeBytes").GetInt64() ? RuleOutcome.Fail("critical", "linux.disk.critical")
                : free < p.GetProperty("warnFreeBytes").GetInt64() ? RuleOutcome.Fail("warning", "linux.disk.warning") : RuleOutcome.Pass("linux.pass");
        }
        else if (id is "LIN-002" or "LIN-007" or "LIN-008")
            result = input.Evidence!.Value.GetProperty("enabled").GetBoolean() ? RuleOutcome.Pass("linux.pass") : RuleOutcome.Fail("critical", "linux.disabled");
        else result = RuleOutcome.Pass("linux.inventory");
        if (check.GetProperty("assessmentMode").GetString() == "informational" || Catalog.AlwaysInformational.Contains(id))
            return result with { Result = null, Severity = null,
                ReasonCode = result.ReasonCode is { } r && Catalog.InformationalReasons.Contains(r) ? r : null };
        return result;
    }
}
