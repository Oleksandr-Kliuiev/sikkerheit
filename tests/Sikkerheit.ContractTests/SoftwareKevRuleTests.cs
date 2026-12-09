using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class SoftwareKevRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static readonly DateTimeOffset Now = new(2026, 10, 30, 8, 0, 0, TimeSpan.Zero);
    private static JsonNode Policy(Action<JsonNode>? edit = null)
    {
        var policy = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
        policy["checks"]!["WIN-016"]!["assessmentMode"] = "assessed";
        var catalog = JsonNode.Parse("""
            {"revision":"reviewed-1","publishedAt":"2026-10-30T07:00:00Z","products":[
              {"name":"Browser","publisher":"Vendor","architecture":"x64","latestVersion":"1.0","cpe":null,
               "advisoriesComplete":true,"advisories":[{"id":"CVE-2026-12345","exactVersion":null,
                 "startIncluding":"1.0","startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}]}],
             "kev":{"sourceUrl":"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
               "catalogVersion":"2026.10.29","dateReleased":"2026-10-29T18:00:00Z","retrievedAt":"2026-10-30T07:00:00Z",
               "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entries":[
                 {"id":"CVE-2026-12345","dateAdded":"2026-10-29","ransomwareCampaignUse":"known","forensicTriage":"yes"}]}}
            """)!;
        edit?.Invoke(catalog); policy["checks"]!["WIN-016"]!["parameters"]!["catalog"] = catalog;
        return policy;
    }

    private static RuleOutcome Run(string version = "1.5", Action<JsonNode>? edit = null)
    {
        var policy = Policy(edit);
        var evidence = JsonSerializer.SerializeToElement(new { products = new[] { new { name = "Browser", publisher = "Vendor", version,
            architecture = "x64", scope = "machine" } }, complete = true, scope = "machine_and_loaded_users" });
        var inventory = new RuleInput("WIN-015", "device", "collected", evidence, null, Now);
        return WindowsRules.Evaluate(new("WIN-016", "device", "collected", JsonSerializer.SerializeToElement(new { inventoryCheckId = "WIN-015" }), null, Now),
            "WIN-016", JsonSerializer.SerializeToElement(policy), new(false, new Dictionary<string, RuleInput> { ["WIN-015"] = inventory }, null) { EvaluatedAt = Now });
    }

    [Fact, Invariant("INV-298")]
    public void Kev_membership_never_establishes_applicability_or_turns_unknown_versions_into_success()
    {
        Assert.Equal("unknown", Run("unparseable").Result);
        Assert.Equal("pass", Run("2.0").Result);
        Assert.Equal("0", Run("2.0").Arguments!["kevAffectedCount"]);
        Assert.Equal("unknown", Run("unparseable", c => c["kev"] = null).Result);
    }

    [Fact]
    public void Affected_cve_is_enriched_once_without_creating_a_second_outcome()
    {
        var outcome = Run(); Assert.Equal("fail", outcome.Result); Assert.Equal("critical", outcome.Severity);
        Assert.Equal("software.kev_fail_named", outcome.Explanation); Assert.Equal("1", outcome.Arguments!["kevAffectedCount"]);
        Assert.Equal("1", outcome.Arguments["kevRansomwareCount"]); Assert.Equal("CVE-2026-12345", outcome.Arguments["kevCves"]);
        Assert.Equal("fresh", outcome.Arguments["kevStatus"]);
        foreach (var language in new[] { "nb", "nn", "en" })
        {
            var text = Texts.Explanation(JsonSerializer.Serialize(new { explanation = outcome.Explanation, arguments = outcome.Arguments }), language);
            Assert.Contains("CISA KEV", text, StringComparison.Ordinal); Assert.Contains("2026-10-29", text, StringComparison.Ordinal);
            Assert.DoesNotContain("{", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Missing_membership_and_unavailable_feed_do_not_remove_an_affected_cve()
    {
        foreach (var outcome in new[] { Run(edit: c => c["kev"] = null), Run(edit: c => c["kev"]!["entries"] = new JsonArray()) })
        { Assert.Equal("fail", outcome.Result); Assert.Equal("critical", outcome.Severity); Assert.Equal("software.fail_named", outcome.Explanation); }
    }

    [Fact]
    public void Stale_feed_is_visible_and_does_not_refresh_the_base_catalog_date()
    {
        var outcome = Run(edit: c => { c["kev"]!["dateReleased"] = "2026-10-01T18:00:00Z";
            c["kev"]!["entries"]![0]!["dateAdded"] = "2026-10-01"; });
        Assert.Equal("fail", outcome.Result); Assert.Equal("software.kev_stale_fail_named", outcome.Explanation);
        Assert.Equal("stale", outcome.Arguments!["kevStatus"]);
        Assert.Equal("unknown", Run(edit: c => c["publishedAt"] = "2026-10-01T18:00:00Z").Result);
    }

    [Fact]
    public void Future_or_ambiguous_metadata_cannot_claim_current_exploitation_evidence()
    {
        var future = Run(edit: c => c["kev"]!["retrievedAt"] = "2026-10-31T08:00:00Z");
        Assert.Equal("software.fail_named", future.Explanation); Assert.Equal("invalid_time", future.Arguments!["kevStatus"]);
        var duplicate = Run(edit: c => c["kev"]!["entries"]!.AsArray().Add(c["kev"]!["entries"]![0]!.DeepClone()));
        Assert.Equal("software.fail_named", duplicate.Explanation); Assert.Equal("invalid_metadata", duplicate.Arguments!["kevStatus"]);
    }

    [Fact]
    public void Policy_accepts_legacy_catalogs_and_rejects_duplicate_unrelated_and_impossible_metadata()
    {
        PolicyRules.Validate(JsonSerializer.SerializeToElement(Policy()));
        PolicyRules.Validate(JsonSerializer.SerializeToElement(Policy(c => c.AsObject().Remove("kev"))));
        foreach (var change in new Action<JsonNode>[] {
            c => c["kev"]!["entries"]!.AsArray().Add(c["kev"]!["entries"]![0]!.DeepClone()),
            c => c["kev"]!["entries"]![0]!["id"] = "CVE-2026-54321",
            c => c["kev"]!["entries"]![0]!["dateAdded"] = "2026-10-31",
            c => c["kev"]!["catalogVersion"] = "2026.02.31" })
            Assert.Throws<ApiProblemException>(() => PolicyRules.Validate(JsonSerializer.SerializeToElement(Policy(change))));
    }
}
