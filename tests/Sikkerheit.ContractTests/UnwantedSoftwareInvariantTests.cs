using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

internal static class UnwantedSoftwareSteps
{
    public static JsonElement Rules(params (string Name, string? Publisher, string Severity)[] rules) =>
        JsonSerializer.SerializeToElement(new { rules = rules.Select(r => new { name = r.Name, publisher = r.Publisher, severity = r.Severity }) });

    public static JsonElement Inventory(bool complete, params (string Name, string Publisher)[] products) =>
        JsonSerializer.SerializeToElement(new
        {
            products = products.Select(p => new { name = p.Name, publisher = p.Publisher, version = "1.0", architecture = "x64", scope = "machine" }),
            complete, scope = "machine_and_loaded_users",
        });

    public static readonly JsonElement List = Rules(("PokerStars", null, "critical"), ("Steam", "Valve", "warning"), ("LogMeIn", null, "warning"));
}

[Enforcement("evaluator")]
public sealed class UnwantedSoftwareEvaluatorInvariantTests
{
    [Fact]
    [Invariant("INV-316")]
    public void Inv316_a_partial_inventory_without_a_match_is_unknown_not_pass()
    {
        var outcome = UnwantedSoftwareRules.Evaluate(
            UnwantedSoftwareSteps.Inventory(false, ("Microsoft Office", "Microsoft Corporation")), UnwantedSoftwareSteps.List).Outcome;
        Assert.Equal(("unknown", "partial_data"), (outcome.Result, outcome.ReasonCode));
        // The same inventory complete is a pass; a publisher condition keeps «Steam» of another publisher out.
        var complete = UnwantedSoftwareRules.Evaluate(UnwantedSoftwareSteps.Inventory(true, ("Microsoft Office", "Microsoft Corporation"),
            ("Steam Audio Plugin", "Other Vendor")), UnwantedSoftwareSteps.List).Outcome;
        Assert.Equal("pass", complete.Result);
    }

    [Fact]
    [Invariant("INV-317")]
    public void Inv317_without_a_fresh_inventory_the_check_is_unknown_not_pass()
    {
        var outcome = UnwantedSoftwareRules.Evaluate(null, UnwantedSoftwareSteps.List);
        Assert.Equal(("unknown", "missing_observation"), (outcome.Outcome.Result, outcome.Outcome.ReasonCode));
        Assert.Null(outcome.Evidence);
        // Without a list the check is not configured: no finding and no missing data.
        var empty = UnwantedSoftwareRules.Evaluate(null, UnwantedSoftwareSteps.Rules()).Outcome;
        Assert.Equal(("pass", (string?)null), (empty.Result, empty.ReasonCode));
    }

    [Fact]
    [Invariant("INV-318")]
    public void Inv318_a_listed_program_is_a_fail_even_on_a_partial_inventory()
    {
        var outcome = UnwantedSoftwareRules.Evaluate(UnwantedSoftwareSteps.Inventory(false, ("PokerStars", "PokerStars Ltd"),
            ("Steam", "Valve Corporation"), ("Microsoft Office", "Microsoft Corporation")), UnwantedSoftwareSteps.List);
        Assert.Equal(("fail", "critical"), (outcome.Outcome.Result, outcome.Outcome.Severity));
        Assert.Equal(("2", "PokerStars, Steam"), (outcome.Outcome.Arguments!["count"], outcome.Outcome.Arguments["names"]));
        var matches = outcome.Evidence!["matches"]!.AsArray();
        Assert.Equal(["PokerStars", "Steam"], matches.Select(m => m!["name"]!.GetValue<string>()));
        Assert.Equal(["critical", "warning"], matches.Select(m => m!["severity"]!.GetValue<string>()));
        Assert.False(outcome.Evidence["complete"]!.GetValue<bool>());
    }
}

[Enforcement("portal_api")]
public sealed class UnwantedSoftwarePolicyInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-319")]
    public async Task Inv319_assessed_needs_win015_and_at_least_one_rule()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var empty = await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011", "WIN-015");
            p["checks"]!["SYS-010"]!["assessmentMode"] = "assessed";
        });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "policy_inputs_missing"), (empty.Status, empty.Body.GetProperty("code").GetString()));
        var withoutInventory = await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011");
            p["checks"]!["SYS-010"]!["assessmentMode"] = "assessed";
            p["checks"]!["SYS-010"]!["parameters"]!["rules"] = new JsonArray(new JsonObject { ["name"] = "PokerStars", ["publisher"] = null, ["severity"] = "critical" });
        });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "policy_inputs_missing"),
            (withoutInventory.Status, withoutInventory.Body.GetProperty("code").GetString()));
    }
}
