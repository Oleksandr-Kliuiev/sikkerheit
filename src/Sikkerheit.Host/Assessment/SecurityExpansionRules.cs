using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

internal static class SecurityExpansionRules
{
    public static RuleOutcome Evaluate(string id, JsonElement e, JsonElement p, WindowsContext context, DateTimeOffset observedAt) => id switch
    {
        "WIN-015" => RuleOutcome.Pass("security.inventory"),
        "WIN-016" => SoftwareVersionRules.Evaluate(context.Input("WIN-015"), p, context.EvaluatedAt ?? observedAt),
        "WIN-017" => Defender(e, p),
        "WIN-018" => Login(e, p),
        "WIN-019" => Audit(e, p),
        "WIN-020" => Accounts(e, p),
        "WIN-021" => Laps(e, p, observedAt),
        "WIN-022" => Virtualization(e, p),
        "WIN-023" => Legacy(e, p),
        "WIN-025" => Credentials(e, p),
        _ => Unknown(),
    };

    private static RuleOutcome Outcome(IEnumerable<bool?> facts, string severity = "warning")
    {
        var list = facts.ToArray();
        if (list.Contains(false)) return RuleOutcome.Fail(severity, "security.fail");
        return list.Length == 0 || list.Contains(null) ? Unknown() : RuleOutcome.Pass("security.pass");
    }

    private static RuleOutcome Unknown() => RuleOutcome.Unknown("unmapped_state", "security.unknown");
    private static RuleOutcome Credentials(JsonElement e, JsonElement p)
    {
        var facts = new List<bool?>();
        if (Required(p, "requireLsaProtection")) facts.Add(Bool(e, "lsaProtectionRunning"));
        if (Required(p, "requireWdigestDisabled")) facts.Add(Bool(e, "wdigestUseLogonCredential") is { } enabled ? !enabled : null);
        return Outcome(facts, "critical");
    }
    private static bool? Bool(JsonElement e, string name) => e.GetProperty(name).ValueKind switch
        { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };
    private static int? Int(JsonElement e, string name) => e.GetProperty(name).ValueKind == JsonValueKind.Number
        ? e.GetProperty(name).GetInt32() : null;
    private static bool Required(JsonElement p, string name) => p.GetProperty(name).GetBoolean();
    private static IEnumerable<string> Strings(JsonElement p, string name) => p.GetProperty(name).EnumerateArray().Select(x => x.GetString()!);

    private static RuleOutcome Defender(JsonElement e, JsonElement p)
    {
        var facts = new List<bool?>();
        foreach (var (setting, field) in new[] { ("requireTamperProtection", "tamperProtected"),
            ("requireCloudProtection", "cloudProtection"), ("requireBlockAtFirstSeen", "blockAtFirstSeen") })
            if (Required(p, setting)) facts.Add(Bool(e, field));
        // Owner decision 2026-12-01: PUA protection alone off is a warning, not critical (it blocks adware and bundled
        // installers, not malware). Tamper, cloud, block at first sight, exclusions and ASR stay critical.
        bool? pua = Required(p, "requirePuaProtection") ? Bool(e, "puaProtection") : true;
        // Owner decision 2026-12-01: a list Windows hides (HideExclusionsFromLocalUsers) is judged by what is visible. A hidden
        // count is not read as zero and not counted; it no longer turns the whole Defender answer into «Ukjent».
        if (Int(e, "exclusionCount") is { } count) facts.Add(count <= p.GetProperty("maxExclusions").GetInt32());
        var rules = e.GetProperty("asrRules").EnumerateArray().ToArray();
        foreach (var id in Strings(p, "requiredAsrRuleIds"))
        {
            var matches = rules.Where(r => r.GetProperty("id").GetString() == id).ToArray();
            facts.Add(matches.Length != 1 || matches[0].GetProperty("action").GetString() == "unknown" ? null
                : matches[0].GetProperty("action").GetString() == "block");
        }
        if (facts.Contains(false)) return RuleOutcome.Fail("critical", "security.fail");
        if (pua == false) return RuleOutcome.Fail("warning", "security.fail");
        facts.Add(pua);
        return Outcome(facts, "critical");
    }

    private static RuleOutcome Login(JsonElement e, JsonElement p) => Outcome([
        Int(e, "inactivitySeconds") is { } seconds ? seconds > 0 && seconds <= p.GetProperty("maxInactivitySeconds").GetInt32() : null,
        !Required(p, "requireUac") ? true : Bool(e, "uacEnabled"),
        Int(e, "minimumPasswordLength") is { } length ? length >= p.GetProperty("minimumPasswordLength").GetInt32() : null,
        Int(e, "lockoutThreshold") is { } threshold ? threshold > 0 && threshold <= p.GetProperty("maxLockoutThreshold").GetInt32() : null,
    ]);

    private static RuleOutcome Audit(JsonElement e, JsonElement p)
    {
        var rows = e.GetProperty("subcategories").EnumerateArray().ToArray();
        var facts = new List<bool?> { e.GetProperty("complete").GetBoolean() ? true : null };
        foreach (var (setting, field) in new[] { ("requiredSuccessIds", "success"), ("requiredFailureIds", "failure") })
            foreach (var id in Strings(p, setting))
            {
                var matches = rows.Where(r => r.GetProperty("id").GetString() == id).ToArray();
                facts.Add(matches.Length == 1 ? matches[0].GetProperty(field).GetBoolean() : null);
            }
        return Outcome(facts);
    }

    private static RuleOutcome Accounts(JsonElement e, JsonElement p)
    {
        var rows = e.GetProperty("accounts").EnumerateArray().ToArray();
        var facts = new List<bool?> { e.GetProperty("complete").GetBoolean() && rows.Length > 0 ? true : null };
        foreach (var account in rows)
        {
            if (Bool(account, "disabled") is true) continue;
            if (Bool(account, "disabled") is null) { facts.Add(null); continue; }
            if (!Required(p, "allowGuest") && account.GetProperty("sid").GetString()!.EndsWith("-501", StringComparison.Ordinal))
                facts.Add(false);
            if (Required(p, "requirePasswords")) facts.Add(Bool(account, "passwordRequired"));
        }
        return Outcome(facts);
    }

    private static RuleOutcome Laps(JsonElement e, JsonElement p, DateTimeOffset observed)
    {
        if (e.GetProperty("policySource").GetString() == "legacy") return Unknown();
        if (Int(e, "backupDirectory") == 0) return RuleOutcome.Fail("warning", "security.fail");
        if (Int(e, "backupDirectory") is not (1 or 2)) return Unknown();
        var at = e.GetProperty("lastBackupAt");
        var id = Int(e, "backupEventId");
        var directory = Int(e, "backupDirectory");
        if (at.ValueKind != JsonValueKind.String || id != (directory == 1 ? 10018 : 10029)) return Unknown();
        var time = at.GetDateTimeOffset();
        if (time > observed) return RuleOutcome.Unknown("evidence_time_invalid", "win.evidence_time_invalid");
        return Outcome([observed - time <= TimeSpan.FromDays(p.GetProperty("maxBackupAgeDays").GetInt32()),
            Int(e, "passwordAgeDays") is { } age ? age <= p.GetProperty("maxPasswordAgeDays").GetInt32() : null]);
    }

    private static RuleOutcome Virtualization(JsonElement e, JsonElement p)
    {
        var facts = new List<bool?>();
        foreach (var (setting, field) in new[] { ("requireVbs", "vbsRunning"), ("requireHvci", "hvciRunning"),
            ("requireCredentialGuard", "credentialGuardRunning") })
            if (Required(p, setting)) facts.Add(Bool(e, field));
        return Outcome(facts);
    }

    private static RuleOutcome Legacy(JsonElement e, JsonElement p)
    {
        var facts = new List<bool?>();
        if (Required(p, "requireSmb1ClientDisabled")) facts.Add(Bool(e, "smb1ClientEnabled") is { } client ? !client : null);
        var services = e.GetProperty("services").EnumerateArray().ToArray();
        foreach (var name in Strings(p, "disabledServices"))
        {
            var matches = services.Where(s => s.GetProperty("name").GetString() == name).ToArray();
            facts.Add(matches.Length != 1 ? null : !matches[0].GetProperty("installed").GetBoolean() ? true
                : Bool(matches[0], "running") is not false ? Bool(matches[0], "running") is true ? false : null
                : matches[0].GetProperty("startMode").GetString() switch { "disabled" => true, "auto" or "manual" => false, _ => null });
        }
        return Outcome(facts);
    }
}
