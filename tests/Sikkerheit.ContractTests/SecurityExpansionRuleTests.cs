using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class SecurityExpansionRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static readonly string Defaults = new PolicyRules(Schemas).DefaultConfiguration;
    private static readonly DateTimeOffset Now = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);
    private static RuleInput Input(string id, JsonNode e) => new(id, "device", "collected", JsonSerializer.SerializeToElement(e), null, Now);
    private static RuleOutcome Run(string id, string json, Action<JsonNode>? change = null)
    {
        var policy = JsonNode.Parse(Defaults)!;
        policy["checks"]![id]!["assessmentMode"] = "assessed";
        change?.Invoke(policy);
        return WindowsRules.Evaluate(Input(id, JsonNode.Parse(json)!), id, JsonSerializer.SerializeToElement(policy), new(false, new Dictionary<string, RuleInput>(), null));
    }

    [Fact, Invariant("INV-215")]
    public void Defender_null_or_audit_only_protection_does_not_pass()
    {
        const string evidence = """{"tamperProtected":null,"cloudProtection":true,"blockAtFirstSeen":true,"puaProtection":true,"exclusionCount":0,"asrRules":[]}""";
        Assert.Equal("unknown", Run("WIN-017", evidence).Result);
        Assert.Equal("fail", Run("WIN-017", evidence.Replace("\"puaProtection\":true", "\"puaProtection\":false")).Result);
    }

    [Fact]
    public void Defender_with_hidden_exclusions_is_judged_by_the_visible_settings()
    {
        // Owner decision 2026-12-01: Windows hides the lists (HideExclusionsFromLocalUsers); the rest still decides.
        const string hidden = """{"tamperProtected":true,"cloudProtection":true,"blockAtFirstSeen":true,"puaProtection":true,"exclusionCount":null,"asrRules":[]}""";
        Assert.Equal("pass", Run("WIN-017", hidden).Result);
        Assert.Equal("fail", Run("WIN-017", hidden.Replace("\"cloudProtection\":true", "\"cloudProtection\":false")).Result);
        Assert.Equal("fail", Run("WIN-017", hidden.Replace("\"exclusionCount\":null", "\"exclusionCount\":99")).Result);
    }

    [Fact]
    public void Defender_with_only_pua_protection_off_is_a_warning()
    {
        // Owner decision 2026-12-01: PUA alone is a warning; the core protections stay critical.
        const string evidence = """{"tamperProtected":true,"cloudProtection":true,"blockAtFirstSeen":true,"puaProtection":false,"exclusionCount":0,"asrRules":[]}""";
        var puaOnly = Run("WIN-017", evidence);
        Assert.Equal(("fail", "warning"), (puaOnly.Result, puaOnly.Severity));
        var withCloud = Run("WIN-017", evidence.Replace("\"cloudProtection\":true", "\"cloudProtection\":false"));
        Assert.Equal(("fail", "critical"), (withCloud.Result, withCloud.Severity));
        var unknownTamper = Run("WIN-017", evidence.Replace("\"tamperProtected\":true", "\"tamperProtected\":null"));
        Assert.Equal(("fail", "warning"), (unknownTamper.Result, unknownTamper.Severity));
    }

    [Fact, Invariant("INV-216")]
    public void Laps_requires_matching_backup_destination_and_fresh_event()
    {
        const string noEvent = """{"policySource":"gpo","backupDirectory":2,"passwordAgeDays":30,"lastBackupAt":null,"backupEventId":null}""";
        Assert.Equal("unknown", Run("WIN-021", noEvent).Result);
        Assert.Equal("fail", Run("WIN-021", noEvent.Replace("\"backupDirectory\":2", "\"backupDirectory\":0")).Result);
        var node = JsonNode.Parse(noEvent)!;
        node["lastBackupAt"] = "2026-10-19T12:00:00Z";
        node["backupEventId"] = 10018;
        Assert.Equal("unknown", Run("WIN-021", node.ToJsonString()).Result);
        node["backupEventId"] = 10029;
        Assert.Equal("pass", Run("WIN-021", node.ToJsonString()).Result);
        node["lastBackupAt"] = "2026-08-01T12:00:00Z";
        Assert.Equal("fail", Run("WIN-021", node.ToJsonString()).Result);
    }

    [Fact, Invariant("INV-217")]
    public void Audit_missing_required_guid_is_unknown() => Assert.Equal("unknown",
        Run("WIN-019", """{"subcategories":[],"complete":true}""").Result);

    [Fact, Invariant("INV-218")]
    public void Unknown_smb1_client_is_not_disabled() => Assert.Equal("unknown",
        Run("WIN-023", """{"smb1ClientEnabled":null,"services":[]}""").Result);

    [Fact, Invariant("INV-219")]
    public void Local_policy_null_is_not_a_secure_default() => Assert.Equal("unknown", Run("WIN-018",
        """{"inactivitySeconds":null,"uacEnabled":true,"minimumPasswordLength":14,"lockoutThreshold":10,"scope":"machine_and_local_accounts"}""").Result);

    [Fact, Invariant("INV-220")]
    public void Hvci_unknown_is_not_running() => Assert.Equal("unknown", Run("WIN-022",
        """{"vbsRunning":true,"hvciRunning":null,"credentialGuardRunning":false}""").Result);

    [Fact, Invariant("INV-221")]
    public void Incomplete_accounts_never_pass_and_guest_is_reported()
    {
        const string account = """{"accounts":[{"sid":"S-1-5-21-1-2-3-501","disabled":true,"passwordRequired":true,"passwordExpires":true}],"complete":false}""";
        Assert.Equal("unknown", Run("WIN-020", account).Result);
        Assert.Equal("fail", Run("WIN-020", account.Replace("\"disabled\":true", "\"disabled\":false")).Result);
    }

    [Theory]
    [InlineData("120.0.6099.110", "pass")]
    [InlineData("119.0.6045.200", "fail")]
    public void The_catalog_the_service_keeps_checks_known_programs_for_the_latest_version_only(string chrome, string expected)
    {
        // Owner decision 2026-12-01: one catalog for every customer from the vendors' own version data; other programs are not gaps.
        var snapshot = new BrowserVersionSnapshot(Now.AddHours(-2), [
            new("Google Chrome", "Google LLC", "x86", "120.0.6099.110", "test"), new("Google Chrome", "Google LLC", "x64", "120.0.6099.110", "test"),
            new("Google Chrome", "Google LLC", "arm64", "120.0.6099.110", "test")]);
        var policy = JsonNode.Parse(Defaults)!;
        policy["checks"]!["WIN-016"]!["assessmentMode"] = "assessed";
        policy["checks"]!["WIN-016"]!["parameters"]!["catalog"] = JsonNode.Parse(SoftwareCatalogSource.Build(snapshot).GetRawText());
        var inventory = Input("WIN-015", JsonNode.Parse($$"""
            {"products":[{"name":"Google Chrome","publisher":"Google LLC","version":"{{chrome}}","architecture":"x64","scope":"machine"},
             {"name":"7-Zip 24.08 (x64)","publisher":"Igor Pavlov","version":"24.08","architecture":"x64","scope":"machine"}],
             "complete":true,"scope":"machine_and_loaded_users"}
            """)!);
        var context = new WindowsContext(false, new Dictionary<string, RuleInput> { ["WIN-015"] = inventory }, null) { EvaluatedAt = Now };
        var outcome = WindowsRules.Evaluate(Input("WIN-016", JsonNode.Parse("""{"inventoryCheckId":"WIN-015"}""")!), "WIN-016",
            JsonSerializer.SerializeToElement(policy), context);
        Assert.Equal(expected, outcome.Result);
        if (expected == "fail") Assert.Equal("warning", outcome.Severity);
    }

    private static RuleOutcome Software(string version, string latest, bool complete = true, bool mapped = true, string? advisory = null)
    {
        var policy = JsonNode.Parse(Defaults)!;
        policy["checks"]!["WIN-016"]!["assessmentMode"] = "assessed";
        policy["checks"]!["WIN-016"]!["parameters"]!["catalog"] = JsonNode.Parse($$"""
            {"revision":"reviewed-1","publishedAt":"2026-10-20T11:00:00Z","products":[
             {"name":"{{(mapped ? "Browser" : "Other")}}","publisher":"Vendor","architecture":"any",
              "latestVersion":"{{latest}}","cpe":"cpe:2.3:a:vendor:browser:*:*:*:*:*:*:*:*",
              "advisoriesComplete":{{complete.ToString().ToLowerInvariant()}},"advisories":[{{advisory}}]}]}
            """);
        var inventory = Input("WIN-015", JsonNode.Parse($$"""
            {"products":[{"name":"Browser","publisher":"Vendor","version":"{{version}}","architecture":"unknown","scope":"machine"}],
             "complete":true,"scope":"machine_and_loaded_users"}
            """)!);
        var context = new WindowsContext(false, new Dictionary<string, RuleInput> { ["WIN-015"] = inventory }, null) { EvaluatedAt = Now };
        return WindowsRules.Evaluate(Input("WIN-016", JsonNode.Parse("""{"inventoryCheckId":"WIN-015"}""")!), "WIN-016",
            JsonSerializer.SerializeToElement(policy), context);
    }

    [Fact, Invariant("INV-214")]
    public void Software_requires_exact_mapping_fresh_complete_data_and_known_versions()
    {
        // Only known programs are checked (owner decision 2026-12-01): a program outside the catalog is not a gap.
        Assert.Equal("pass", Software("1.2", "1.2", mapped: false).Result);
        Assert.Equal("unknown", Software("1.2", "1.2", complete: false).Result);
        Assert.Equal("unknown", Software("1.2-beta", "1.2").Result);
        Assert.Equal("pass", Software("1.2.0", "1.2").Result);
        Assert.Equal("fail", Software("1.9", "1.10").Result);
        Assert.Equal("fail", Software("1.0", "2.0", complete: false).Result);
    }

    [Fact]
    public void Software_failure_names_the_program_with_installed_and_current_version()
    {
        // The technician acts on a name and two versions, not on a count of «outdated products».
        var outdated = Software("1.9", "1.10");
        Assert.Equal("software.outdated_named", outdated.Explanation);
        Assert.Equal("Browser 1.9 \u2192 1.10", outdated.Arguments!["products"]);
        const string cve = """{"id":"CVE-2026-12345","exactVersion":null,"startIncluding":"1.0","startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}""";
        var vulnerable = Software("1.5", "1.5", advisory: cve);
        Assert.Equal("software.fail_named", vulnerable.Explanation);
        Assert.Equal("Browser 1.5", vulnerable.Arguments!["products"]);
        foreach (var outcome in new[] { outdated, vulnerable })
        foreach (var language in new[] { "nb", "nn", "en" })
        {
            var text = Texts.Explanation(JsonSerializer.Serialize(new { explanation = outcome.Explanation, arguments = outcome.Arguments }), language);
            Assert.Contains("Browser 1.", text, StringComparison.Ordinal);
            Assert.DoesNotContain("{", text, StringComparison.Ordinal);
            Assert.DoesNotContain(": .", text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("1.0", "fail")]
    [InlineData("1.9.9", "fail")]
    [InlineData("2.0", "pass")]
    public void Cve_end_exclusive_is_not_affected(string version, string expected)
    {
        const string cve = """{"id":"CVE-2026-12345","exactVersion":null,"startIncluding":"1.0","startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}""";
        Assert.Equal(expected, Software(version, "1.0", advisory: cve).Result);
    }

    [Fact]
    public void Contradictory_cve_bounds_do_not_prove_a_safe_version()
    {
        const string cve = """{"id":"CVE-2026-12345","exactVersion":null,"startIncluding":"3.0","startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}""";
        Assert.Equal("unknown", Software("2.0", "2.0", advisory: cve).Result);
    }

    [Fact]
    public void Invalid_catalog_bounds_are_rejected_before_a_policy_revision_can_be_saved()
    {
        var policy = JsonNode.Parse(Defaults)!;
        policy["checks"]!["WIN-016"]!["parameters"]!["catalog"] = JsonNode.Parse("""
            {"revision":"invalid","publishedAt":"2026-10-20T11:00:00Z","products":[
             {"name":"Browser","publisher":"Vendor","architecture":"any","latestVersion":"2.0",
              "cpe":"cpe:2.3:a:vendor:browser:*:*:*:*:*:*:*:*","advisoriesComplete":true,
              "advisories":[{"id":"CVE-2026-12345","exactVersion":null,"startIncluding":"3.0",
                  "startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}]}]}
            """);
        var error = Assert.Throws<Sikkerheit.Host.Platform.ApiProblemException>(() => PolicyRules.Validate(JsonSerializer.SerializeToElement(policy)));
        Assert.Contains("contradictory", error.Message);
    }

    [Theory]
    [InlineData("M365-008", "INV-225")]
    [InlineData("M365-009", "INV-226")]
    [InlineData("M365-010", "INV-227")]
    public void Unavailable_cloud_sources_never_pass(string id, string unused)
    {
        _ = unused;
        var p = JsonNode.Parse(Defaults)!;
        p["checks"]![id]!["assessmentMode"] = "assessed";
        var result = RuleEngine.Evaluate(new RuleInput(id, "tenant", "unavailable", null, "permission_denied", Now), id,
            JsonSerializer.SerializeToElement(p));
        Assert.Equal("unknown", result.Result);
    }

    [Fact, Invariant("INV-225")]
    public void Stale_intune_is_unknown()
    {
        var e = JsonNode.Parse("""{"complete":true,"devices":[{"id":"test","entraDeviceId":null,"lastSeenAt":"2026-09-01T00:00:00Z","complianceState":"compliant","encrypted":true}]}""")!;
        Assert.Equal("unknown", Cloud("M365-008", e).Result);
        e["devices"]![0]!["lastSeenAt"] = "2026-10-20T11:00:00Z";
        Assert.Equal("pass", Cloud("M365-008", e).Result);
        e["complete"] = false;
        Assert.Equal("unknown", Cloud("M365-008", e).Result);
    }

    [Fact, Invariant("INV-226")]
    public void Defender_requires_expected_device_mapping()
    {
        var e = JsonNode.Parse("""{"complete":true,"devices":[{"id":"test","entraDeviceId":null,"lastSeenAt":"2026-10-20T11:00:00Z","health":"active","risk":"low","onboarded":true}]}""")!;
        Assert.Equal("unknown", Cloud("M365-009", e).Result);
        e["devices"]![0]!["risk"] = "high";
        Assert.Equal("fail", Cloud("M365-009", e).Result);
    }

    [Fact, Invariant("INV-227")]
    public void Future_or_zero_max_score_never_passes()
    {
        var e = JsonNode.Parse("""{"createdAt":"2026-10-21T11:00:00Z","currentScore":100,"maxScore":100}""")!;
        Assert.Equal("unknown", Cloud("M365-010", e).Result);
        e["createdAt"] = "2026-10-20T11:00:00Z";
        e["maxScore"] = 0;
        Assert.Equal("unknown", Cloud("M365-010", e).Result);
    }

    private static RuleOutcome Cloud(string id, JsonNode evidence)
    {
        var p = JsonNode.Parse(Defaults)!;
        p["checks"]![id]!["assessmentMode"] = "assessed";
        return RuleEngine.Evaluate(Input(id, evidence), id, JsonSerializer.SerializeToElement(p));
    }
}
