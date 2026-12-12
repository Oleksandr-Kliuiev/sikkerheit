using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Reports;

/// <summary>Bounded, allowlisted summaries of the saved observation; no policy evaluation or raw JSON/identities.</summary>
public static class NativeReportFacts
{
    public static IReadOnlyList<ReportFact> Read(string checkId, string? evidence, string language, bool legacyLabels = false)
    {
        if (checkId.StartsWith("M365-", StringComparison.Ordinal)) return CloudReportFacts.Read(checkId, evidence, language);
        if (checkId.StartsWith("LIN-", StringComparison.Ordinal)) return LinuxReportFacts.Read(checkId, evidence, language);
        if (checkId is "SYS-005" or "SYS-006") return BackupReportFacts.Read(checkId, evidence, language);
        if (checkId.StartsWith("DNS-", StringComparison.Ordinal)) return DomainReportFacts.Read(checkId, evidence, language, legacyLabels);
        if (Assessment.ServiceControls.IsControl(checkId)) return ServiceReportFacts.Read(checkId, evidence, language);
        if (!checkId.StartsWith("WIN-", StringComparison.Ordinal) && !checkId.StartsWith("MAC-", StringComparison.Ordinal)) return [];
        string T(string key) => ReportTexts.Get(key, language);
        var unknown = T("unknownValue");
        if (evidence is null) return [new(T("fact.unavailable"), unknown)];
        using var document = JsonDocument.Parse(evidence);
        var e = document.RootElement; var rows = new List<ReportFact>();
        JsonElement Get(string field) => e.TryGetProperty(field, out var value) ? value : default;
        string Value(JsonElement v) => v.ValueKind switch
        {
            JsonValueKind.True => T("yes"), JsonValueKind.False => T("no"),
            JsonValueKind.Number => v.GetRawText(), JsonValueKind.String => v.GetString() is { Length: > 0 } text ? text[..Math.Min(text.Length, 160)] : unknown,
            _ => unknown,
        };
        void Add(string label, string value) => rows.Add(new(T("fact." + label), value));
        void Field(string label, string field) => Add(label, Value(Get(field)));
        void State(string label, string field)
        {
            var v = Get(field); var key = v.ValueKind == JsonValueKind.String ? "value." + v.GetString() : "";
            Add(label, ReportTexts.Has(key) ? T(key) : unknown);
        }
        void At(string label, string field)
        {
            var v = Get(field);
            Add(label, v.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(v.GetString(), CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var at) ? at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : unknown);
        }
        JsonElement[] Items(string field) => Get(field) is { ValueKind: JsonValueKind.Array } array ? array.EnumerateArray().ToArray() : [];
        void Count(string label, string field) => Add(label, Get(field).ValueKind == JsonValueKind.Array ? Items(field).Length.ToString(CultureInfo.InvariantCulture) : unknown);
        void Disk()
        {
            foreach (var (label, field) in new[] { ("totalSpace", "totalBytes"), ("freeSpace", "freeBytes") })
                Add(label, Get(field).TryGetInt64Safe(out var bytes) ? (bytes / 1073741824d).ToString("0.00", CultureInfo.InvariantCulture) + " GiB" : unknown);
        }
        void Metric(string field) => Field("health." + field, field);
        void Timestamp(string field) => At("health." + field, field);
        switch (checkId)
        {
            case "WIN-001": case "MAC-001": Disk(); break;
            case "WIN-002": State("encryption", "volumeStatus"); State("protection", "protectionStatus"); Field("percent", "encryptionPercentage"); break;
            case "WIN-003":
                var products = Items("products");
                Add("products", Get("products").ValueKind != JsonValueKind.Array ? unknown : products.Length == 0 ? T("value.none")
                    : string.Join("; ", products.Take(10).Select(p => Value(p.GetProperty("provider")) + ": " +
                        (p.TryGetProperty("productState", out var state) && ReportTexts.Has("value." + state.GetString())
                            ? T("value." + state.GetString()) : unknown))));
                var defender = Get("defender");
                if (defender.ValueKind == JsonValueKind.Object)
                {
                    Add("mode", defender.TryGetProperty("amRunningMode", out var mode) && ReportTexts.Has("value."+mode.GetString()) ? T("value."+mode.GetString()) : unknown);
                    Add("realtime", defender.TryGetProperty("realTimeProtectionEnabled", out var realtime) ? Value(realtime) : unknown);
                }
                break;
            case "WIN-004": At("signatures", "signatureLastUpdatedAt"); break;
            case "WIN-005": Field("domain", "domainEnabled"); Field("private", "privateEnabled"); Field("public", "publicEnabled"); break;
            case "WIN-006": At("search", "lastSearchSuccessAt"); At("install", "lastInstallSuccessAt"); Field("wsus", "wsusConfigured"); break;
            case "WIN-007": Field("reboot", "rebootRequired"); At("boot", "lastBootAt"); break;
            case "WIN-008": Count("directMembers", "members"); Add("scope", T("fact.directOnly")); break;
            case "WIN-009": Field("enabled", "enabled"); State("platform", "platform"); break;
            case "WIN-010": State("join", "joinType"); break;
            case "WIN-011": Field("edition", "editionId"); Field("version", "displayVersion"); Add("build", Value(Get("build"))+"."+Value(Get("ubr"))); Field("architecture", "architecture"); break;
            case "WIN-012": Field("present", "present"); Field("enabled", "enabled"); Field("activated", "activated"); Field("version", "specVersion"); break;
            case "WIN-013": Field("enabled", "rdpEnabled"); Field("nla", "nlaRequired"); break;
            case "WIN-014": Field("enabled", "smb1ServerEnabled"); break;
            case "WIN-015":
                Count("productCount", "products"); Field("complete", "complete"); Add("scope", T("fact.softwareScope"));
                Add("productSample", Get("products").ValueKind != JsonValueKind.Array ? unknown : Items("products").Length == 0 ? T("value.none")
                    : string.Join("; ", Items("products").Take(10).Select(p => Value(p.GetProperty("name"))+" "+Value(p.GetProperty("version")))));
                break;
            case "WIN-016": Add("inventory", T("information.WIN-015")); break;
            case "WIN-017":
                Field("tamper", "tamperProtected"); Field("cloud", "cloudProtection"); Field("firstSeen", "blockAtFirstSeen"); Field("pua", "puaProtection"); Field("exclusions", "exclusionCount");
                Add("asr", Get("asrRules").ValueKind == JsonValueKind.Array ? Items("asrRules").Length+" / "+Items("asrRules").Count(r => r.GetProperty("action").GetString()=="block") : unknown); break;
            case "WIN-018": Field("inactivity", "inactivitySeconds"); Field("uac", "uacEnabled"); Field("passwordLength", "minimumPasswordLength"); Field("lockout", "lockoutThreshold"); break;
            case "WIN-019":
                // From v9 the label avoids «revisjon», which in the reports means the half-year security revision.
                Count("auditCategories", "subcategories");
                foreach (var (label, field) in new[] { ("auditSuccess", "success"), ("auditFailure", "failure") })
                    Add(label, Get("subcategories").ValueKind == JsonValueKind.Array ? Items("subcategories").Count(r => r.GetProperty(field).ValueKind==JsonValueKind.True).ToString(CultureInfo.InvariantCulture) : unknown);
                Field("complete", "complete"); break;
            case "WIN-020":
                Count("accounts", "accounts"); Field("complete", "complete");
                var accounts = Items("accounts");
                Add("activeAccounts", Get("accounts").ValueKind != JsonValueKind.Array || accounts.Any(a => a.GetProperty("disabled").ValueKind==JsonValueKind.Null) ? unknown : accounts.Count(a => a.GetProperty("disabled").ValueKind==JsonValueKind.False).ToString(CultureInfo.InvariantCulture));
                Add("noPassword", Get("accounts").ValueKind != JsonValueKind.Array || accounts.Any(a => a.GetProperty("disabled").ValueKind==JsonValueKind.Null ||
                    a.GetProperty("disabled").ValueKind==JsonValueKind.False && a.GetProperty("passwordRequired").ValueKind==JsonValueKind.Null) ? unknown : accounts.Count(a => a.GetProperty("disabled").ValueKind==JsonValueKind.False && a.GetProperty("passwordRequired").ValueKind==JsonValueKind.False).ToString(CultureInfo.InvariantCulture)); break;
            case "WIN-021":
                State("policySource", "policySource");
                Add("backupTarget", Get("backupDirectory").TryGetInt64Safe(out var target) ? target switch { 0 => T("value.none"), 1 => "Microsoft Entra", 2 => "Active Directory", _ => unknown } : unknown);
                Field("passwordAge", "passwordAgeDays"); At("lastBackup", "lastBackupAt"); break;
            case "WIN-022": Field("vbs", "vbsRunning"); Field("credentialGuard", "credentialGuardRunning"); Field("hvci", "hvciRunning"); break;
            case "WIN-023":
                Field("smbClient", "smb1ClientEnabled");
                var services = Items("services");
                Add("services", services.Length == 0 ? unknown : string.Join("; ", services.Take(10)
                    .Select(s => Value(s.GetProperty("name"))+": "+Value(s.GetProperty("installed"))+" / "+Value(s.GetProperty("running"))))); break;
            case "MAC-002": case "MAC-003": case "MAC-004": case "MAC-005": Field("enabled", "enabled"); break;
            case "MAC-006": Field("autoCheck", "automaticCheckEnabled"); Field("autoDownload", "automaticDownloadEnabled"); Field("criticalUpdates", "criticalUpdateInstallEnabled"); break;
            case "MAC-007": Field("directMembers", "count"); Add("scope", T("fact.directOnly")); break;
            case "MAC-008": Field("version", "productVersion"); Field("build", "buildVersion"); Field("architecture", "architecture"); break;
            case "WIN-024": Field("firewallRules", "rulesInspected"); Field("broadRules", "broadManagementAllowCount"); Field("unresolvedRules", "unresolvedRuleCount"); Field("complete", "complete"); break;
            case "WIN-025": State("lsaMode", "lsaProtectionMode"); Field("lsaRunning", "lsaProtectionRunning"); Field("wdigestSetting", "wdigestUseLogonCredential"); Add("scope", T("fact.machineOnly")); break;
            case "WIN-026": case "MAC-011":
                Metric("drives"); State("health.status", "status"); break;
            case "WIN-027": case "MAC-012":
                Metric("present");
                if (Get("present").ValueKind == JsonValueKind.True) Metric("capacityPercent");
                break;
            case "WIN-028": Field("enabled", "enabled"); Timestamp("lastScanAt"); break;
            case "WIN-029":
                Metric("consecutiveFailures"); Timestamp("lastAttemptAt");
                if (Get("sameUpdateFailures").ValueKind == JsonValueKind.Number) Metric("sameUpdateFailures");
                break;
            case "WIN-030": Field("health.shutdowns", "count"); break;
            case "WIN-031": Metric("checked"); Count("health.stopped", "stopped"); break;
            case "WIN-032":
                Metric("checked");
                if (Get("earliestExpiry").ValueKind == JsonValueKind.String) Timestamp("earliestExpiry");
                if (Get("boundCount").ValueKind == JsonValueKind.Number) Metric("boundCount");
                if (Get("boundExpiry").ValueKind == JsonValueKind.String) Timestamp("boundExpiry");
                break;
            case "WIN-033": case "MAC-013":
                Metric("configured");
                if (Get("configured").ValueKind != JsonValueKind.False)
                {
                    Timestamp("lastSuccessAt");
                    if (Get("lastFailureAt").ValueKind == JsonValueKind.String) Timestamp("lastFailureAt");
                }
                if (Get("destinations").ValueKind == JsonValueKind.Number)
                {
                    Metric("destinations"); Metric("withoutSnapshot"); Timestamp("oldestSuccessAt");
                }
                break;
            case "WIN-034": Metric("offsetSeconds"); break;
            case "WIN-035": Field("health.crashes", "count"); break;
            case "WIN-036": case "MAC-016": Metric("logicalCpus"); Metric("memoryMiB"); break;
            case "MAC-014": Count("productCount", "products"); Field("complete", "complete"); break;
            case "MAC-015": Metric("availableUpdates"); Timestamp("lastCheckedAt"); break;
            case "MAC-009": Field("lockPassword", "passwordRequired"); Field("lockDelay", "passwordDelaySeconds"); Field("displayIdle", "maxDisplayIdleSeconds"); Field("saverIdle", "screenSaverIdleSeconds"); Field("complete", "powerProfilesComplete"); break;
            case "MAC-010":
                Field("xprotectVersion", "configurationVersion"); At("xprotectInstalled", "configurationInstalledAt");
                Field("payloadVersion", "payloadVersion"); At("payloadInstalled", "payloadInstalledAt");
                if (e.TryGetProperty("configurationBundleVersion", out _)) Field("xprotectBundleVersion", "configurationBundleVersion");
                if (e.TryGetProperty("payloadBundleVersion", out _)) Field("payloadBundleVersion", "payloadBundleVersion");
                Field("criticalUpdates", "automaticSecurityUpdatesEnabled"); break;
        }
        return rows;
    }

    private static bool TryGetInt64Safe(this JsonElement value, out long number)
    {
        number = 0; return value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out number);
    }
}
