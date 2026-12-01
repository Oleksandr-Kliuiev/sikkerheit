using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>Organization assurance is evaluated only from complete, scoped, recent source facts.</summary>
internal static class AssuranceRules
{
    // Informational completeness describes collected facts, independent of policy thresholds or findings.
    internal static bool ApplicationPermissionsIncomplete(JsonElement evidence)
        => !evidence.GetProperty("complete").GetBoolean() || Rows(evidence, "applications")
            .Any(app => !app.GetProperty("permissionsComplete").GetBoolean());

    internal static bool ApplicationLifecycleIncomplete(JsonElement evidence)
        => !evidence.GetProperty("complete").GetBoolean() || Rows(evidence, "applications").Any(app =>
            app.GetProperty("managedLocally").GetBoolean() &&
            (app.GetProperty("ownerCount").ValueKind != JsonValueKind.Number || !app.GetProperty("credentialsComplete").GetBoolean()
             || Rows(app, "credentials").Any(credential => credential.GetProperty("expiresAt").ValueKind != JsonValueKind.String)));

    public static RuleOutcome Evaluate(RuleInput input, JsonElement p)
    {
        var e = input.Evidence!.Value;
        var now = input.EvaluatedAt ?? input.ObservedAt!.Value;
        if (input.CheckId == "SYS-004") return Coverage(e, p, now);
        if (!Fresh(e, p, now)) return Unknown();
        return input.CheckId switch
        {
            "SYS-005" or "SYS-006" => Backups(input.CheckId, e, p, now),
            "SYS-011" or "SYS-012" => DirectoryRules.Evaluate(input.CheckId, e, p, now),
            "SYS-007" or "SYS-008" => Mail(input.CheckId, e, p),
            "SYS-009" => Domains(e, p),
            "M365-011" or "M365-012" => Applications(input.CheckId, e, p, now),
            _ => Unknown(),
        };
    }

    internal static bool Fresh(JsonElement e, JsonElement p, DateTimeOffset now) => e.GetProperty("complete").GetBoolean()
        && e.GetProperty("observedAt").ValueKind == JsonValueKind.String
        && e.GetProperty("observedAt").GetDateTimeOffset() <= now
        && now - e.GetProperty("observedAt").GetDateTimeOffset() <= TimeSpan.FromHours(p.GetProperty("maxSnapshotAgeHours").GetInt32());
    private static HashSet<string> Set(JsonElement e, string key) => e.GetProperty(key).EnumerateArray()
        .Select(v => v.GetString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
    private static bool? Bool(JsonElement e, string key) => e.GetProperty(key).ValueKind switch
        { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };
    private static RuleOutcome Outcome(bool failed, bool unknown, int count = 0) => failed
        ? RuleOutcome.Fail("warning", "assurance.fail", new Dictionary<string, string> { ["count"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture) })
        : unknown ? Unknown() : RuleOutcome.Pass("assurance.pass");
    private static RuleOutcome Unknown() => RuleOutcome.Unknown("partial_data", "assurance.unknown");
    private static JsonElement[] Rows(JsonElement e, string key) => e.GetProperty(key).EnumerateArray().ToArray();
    private static bool Duplicated(IEnumerable<string?> ids) { var values = ids.ToArray(); return values.Any(string.IsNullOrEmpty)
        || values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length; }

    private static RuleOutcome Coverage(JsonElement e, JsonElement p, DateTimeOffset now)
    {
        var required = new List<string> { "atera", "agent" };
        if (p.GetProperty("requireIntune").GetBoolean()) required.Add("intune");
        if (p.GetProperty("requireDefender").GetBoolean()) required.Add("defender");
        if (required.Any(source => !Fresh(e.GetProperty(source), p, now)) || e.GetProperty("ambiguousBindings").GetInt32() != 0) return Unknown();
        if (e.TryGetProperty("excludedDevices", out var exclusions)
            && exclusions.EnumerateArray().Any(row => row.GetProperty("expiresAt").GetDateTimeOffset() <= now)) return Unknown();
        var rows = Rows(e, "devices");
        var missing = e.GetProperty("unmatchedAgentCount").GetInt32();
        // Owner decision 2026-12-01: a complete, fresh Atera list without workstations and no PC with the agent means the
        // customer has no PCs to cover («Gjelder ikke»). PCs with the agent but none in Atera stay «Ukjent».
        if (rows.Length == 0) return missing == 0 ? RuleOutcome.NotApplicable("assurance.not_applicable.no_pcs") : Unknown();
        if (Duplicated(rows.Select(r => r.GetProperty("ateraAgentId").GetString()))) return Unknown();
        var unknown = false;
        foreach (var row in rows) foreach (var source in required.Where(s => s != "atera"))
        {
            var state = row.GetProperty(source).GetString();
            if (state is "missing" or "stale" or "unmapped") missing++;
            else if (state != "present") unknown = true;
        }
        return Outcome(missing > 0, unknown, missing);
    }

    private static RuleOutcome Backups(string id, JsonElement e, JsonElement p, DateTimeOffset now)
    {
        var expected = Set(p, "expectedWorkloadIds");
        var rows = Rows(e, "workloads");
        if (expected.Count == 0 || Duplicated(rows.Select(r => r.GetProperty("id").GetString()))) return Unknown();
        var failed = false; var unknown = false; var count = 0;
        foreach (var key in expected)
        {
            var job = BackupJob(id, rows.FirstOrDefault(r => r.GetProperty("id").GetString()!.Equals(key, StringComparison.OrdinalIgnoreCase)), p, now);
            failed |= job.Failed; unknown |= job.Unknown; count += job.Count;
        }
        return Outcome(failed, unknown, count);
    }

    /// <summary>
    /// The SYS-005/SYS-006 judgment of one expected job, shared with the report so its per-job lines never disagree with the
    /// check: "fail", "unknown" (missing, future or partial facts) or "ok". Snapshot freshness is checked by the caller.
    /// </summary>
    internal static string BackupJobState(string id, JsonElement? row, JsonElement p, DateTimeOffset now)
    {
        var job = BackupJob(id, row is { ValueKind: JsonValueKind.Object } value ? value : default, p, now);
        return job.Failed ? "fail" : job.Unknown ? "unknown" : "ok";
    }

    private static (bool Failed, bool Unknown, int Count) BackupJob(string id, JsonElement row, JsonElement p, DateTimeOffset now)
    {
        if (row.ValueKind != JsonValueKind.Object) return (true, false, 1);
        var failed = false; var unknown = false; var count = 0;
        var field = id == "SYS-005" ? "lastSuccessAt" : "lastRestoreTestAt";
        var at = row.GetProperty(field);
        if (at.ValueKind != JsonValueKind.String) unknown = true;
        else if (at.GetDateTimeOffset() > now) unknown = true;
        else if (now - at.GetDateTimeOffset() > (id == "SYS-005"
            ? TimeSpan.FromHours(p.GetProperty("maxBackupAgeHours").GetInt32())
            : TimeSpan.FromDays(p.GetProperty("maxRestoreTestAgeDays").GetInt32()))) { failed = true; count++; }
        if (id == "SYS-006")
        {
            var result = row.GetProperty("lastRestoreTestResult").GetString();
            if (result == "failed") { failed = true; count++; }
            else if (result != "success") unknown = true;
            return (failed, unknown, count);
        }
        var attempt = row.GetProperty("lastAttemptAt");
        if (attempt.ValueKind != JsonValueKind.String || attempt.GetDateTimeOffset() > now) unknown = true;
        else if (row.GetProperty("lastAttemptStatus").GetString() == "failed"
            && (at.ValueKind != JsonValueKind.String || attempt.GetDateTimeOffset() >= at.GetDateTimeOffset())) { failed = true; count++; }
        else if (row.GetProperty("lastAttemptStatus").GetString() == "unknown") unknown = true;
        var retention = row.GetProperty("retentionDays");
        if (retention.ValueKind != JsonValueKind.Number) unknown = true;
        else if (retention.GetInt32() < p.GetProperty("minimumRetentionDays").GetInt32()) { failed = true; count++; }
        if (p.GetProperty("requireImmutable").GetBoolean())
        {
            if (Bool(row, "immutable") is false) { failed = true; count++; }
            else if (Bool(row, "immutable") is null) unknown = true;
        }
        return (failed, unknown, count);
    }

    private static RuleOutcome Mail(string id, JsonElement e, JsonElement p)
    {
        var expected = Set(p, "expectedMailboxIds");
        var rows = Rows(e, "mailboxes");
        if (expected.Count == 0 || Duplicated(rows.Select(r => r.GetProperty("id").GetString()))) return Unknown();
        var allowed = Set(p, id == "SYS-007" ? "allowedForwardingMailboxIds" : "allowedSmtpMailboxIds");
        var failed = id == "SYS-008" && Bool(e, "smtpAuthDisabled") is false;
        var unknown = id == "SYS-008" && Bool(e, "smtpAuthDisabled") is null;
        var count = failed ? 1 : 0;
        foreach (var key in expected)
        {
            var matches = rows.Where(r => r.GetProperty("id").GetString()!.Equals(key, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length == 0) { unknown = true; continue; }
            var row = matches[0];
            if (id == "SYS-008")
            {
                if (allowed.Contains(key)) continue;
                var disabled = Bool(row, "smtpAuthDisabled") ?? Bool(e, "smtpAuthDisabled");
                if (disabled is false) { failed = true; count++; } else if (disabled is null) unknown = true;
            }
            else
            {
                var forwarding = Bool(row, "forwardingExternal");
                var external = row.GetProperty("externalInboxRules");
                var suspicious = row.GetProperty("suspiciousInboxRules");
                if (!allowed.Contains(key))
                {
                    if (forwarding is true || external.ValueKind == JsonValueKind.Number && external.GetInt32() > 0) { failed = true; count++; }
                    if (forwarding is null || external.ValueKind != JsonValueKind.Number) unknown = true;
                }
                if (suspicious.ValueKind != JsonValueKind.Number) unknown = true;
                else if (suspicious.GetInt32() > 0) { failed = true; count++; }
            }
        }
        return Outcome(failed, unknown, count);
    }

    private static RuleOutcome Domains(JsonElement e, JsonElement p)
    {
        var rows = Rows(e, "domains");
        // Without a list in the policy every verified domain of the tenant is expected (owner decision 2026-12-01).
        var expected = Set(p, "expectedDomains");
        if (expected.Count == 0) expected = rows.Select(r => r.GetProperty("name").GetString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (expected.Count == 0 || Duplicated(rows.Select(r => r.GetProperty("name").GetString()))) return Unknown();
        var failed = false; var unknown = false; var count = 0;
        foreach (var domain in expected)
        {
            var matches = rows.Where(r => r.GetProperty("name").GetString()!.Equals(domain, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1) { unknown = true; continue; }
            foreach (var key in new[] { "spf", "dkim", "dmarc" })
            {
                var status = matches[0].GetProperty(key).GetString();
                if (status == "fail") { failed = true; count++; } else if (status != "pass") unknown = true;
            }
        }
        return Outcome(failed, unknown, count);
    }

    private static RuleOutcome Applications(string id, JsonElement e, JsonElement p, DateTimeOffset now)
    {
        var rows = Rows(e, "applications");
        if (Duplicated(rows.Select(r => r.GetProperty("id").GetString()))) return Unknown();
        var failed = false; var unknown = false; var count = 0; var local = 0;
        foreach (var app in rows)
        {
            if (id == "M365-011")
            {
                // Disabled applications still have grants which can be used if they are re-enabled.
                if (Set(p, "allowedApplicationIds").Contains(app.GetProperty("appId").GetString()!)) continue;
                if (!app.GetProperty("permissionsComplete").GetBoolean()) unknown = true;
                var risky = Set(p, "riskyPermissions");
                if (Set(app, "applicationPermissions").Concat(Set(app, "delegatedPermissions")).Any(risky.Contains)) { failed = true; count++; }
            }
            else if (app.GetProperty("managedLocally").GetBoolean())
            {
                local++;
                if (p.GetProperty("requireOwner").GetBoolean())
                {
                    if (app.GetProperty("ownerCount").ValueKind != JsonValueKind.Number) unknown = true;
                    else if (app.GetProperty("ownerCount").GetInt32() == 0) { failed = true; count++; }
                }
                if (!app.GetProperty("credentialsComplete").GetBoolean()) unknown = true;
                foreach (var credential in Rows(app, "credentials"))
                {
                    var expires = credential.GetProperty("expiresAt");
                    if (expires.ValueKind != JsonValueKind.String) unknown = true;
                    else if (expires.GetDateTimeOffset() <= now.AddDays(p.GetProperty("warnCredentialDays").GetInt32())) { failed = true; count++; }
                }
            }
        }
        if (id == "M365-012" && local == 0 && !unknown) return RuleOutcome.NotApplicable("assurance.not_applicable");
        return Outcome(failed, unknown, count);
    }
}
