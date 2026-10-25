using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Local TPM, RDP and SMBv1 rules, after the common clock/applicability/collection checks.</summary>
internal static class ExtendedWindowsRules
{
    public static RuleOutcome Tpm(JsonElement evidence)
    {
        if (!evidence.GetProperty("present").GetBoolean())
            return RuleOutcome.Fail("warning", "win-012.fail.absent");
        var enabled = evidence.GetProperty("enabled");
        var activated = evidence.GetProperty("activated");
        var version = evidence.GetProperty("specVersion").GetString();
        if (enabled.ValueKind == JsonValueKind.False || activated.ValueKind == JsonValueKind.False || version == "1.2")
            return RuleOutcome.Fail("warning", "win-012.fail.state");
        if (enabled.ValueKind != JsonValueKind.True || activated.ValueKind != JsonValueKind.True || version != "2.0")
            return RuleOutcome.Unknown("unmapped_state", "win-012.unknown");
        return RuleOutcome.Pass("win-012.pass");
    }

    public static RuleOutcome Rdp(JsonElement evidence)
    {
        if (!evidence.GetProperty("rdpEnabled").GetBoolean())
            return RuleOutcome.Pass("win-013.pass.disabled");
        return evidence.GetProperty("nlaRequired").ValueKind switch
        {
            JsonValueKind.True => RuleOutcome.Pass("win-013.pass.nla"),
            JsonValueKind.False => RuleOutcome.Fail("critical", "win-013.fail"),
            _ => RuleOutcome.Unknown("unmapped_state", "win-013.unknown"),
        };
    }

    public static RuleOutcome Smb1(JsonElement evidence) => evidence.GetProperty("smb1ServerEnabled").GetBoolean()
        ? RuleOutcome.Fail("critical", "win-014.fail")
        : RuleOutcome.Pass("win-014.pass");
}
