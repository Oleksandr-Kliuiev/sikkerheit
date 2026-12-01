using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Conditional Access What If as optional M365-003 evidence: collected by option, never a verdict.</summary>
public sealed class MfaWhatIfTests
{
    private const string GlobalAdmin = "62e90394-69f5-4237-9190-012177145e10";
    private static readonly ContractSchemas Schemas = new();

    private static (FakeGraph Graph, FakeTenant Tenant, FakeUser Admin) Arrange(string perUserState = "disabled")
    {
        var graph = new FakeGraph(); var tenant = graph.AddTenant();
        // An enabled policy that is not unconditional: M365-003 stays unknown and the simulation has something to refine.
        tenant.ConditionalAccessPolicies.Add(ConditionalAccess.MfaPolicy("enabled", false));
        var admin = tenant.AddUser("admin", methods: ["#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"]);
        tenant.Assignments.Add((admin.Id, GlobalAdmin, false));
        tenant.PerUserMfa[admin.Id] = perUserState;
        return (graph, tenant, admin);
    }

    private static JsonObject? WhatIf(CollectionOutcome result) =>
        Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-003")["evidence"]!["whatIf"] as JsonObject;

    [Fact]
    public async Task Simulation_is_off_by_default_and_evidence_then_has_no_what_if()
    {
        var (graph, tenant, _) = Arrange(); using var _g = graph;
        var result = await Collect(graph, tenant, users: 0);
        Assert.Null(WhatIf(result));
        Assert.DoesNotContain(graph.Requests, r => r.Contains("conditionalAccess/evaluate", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_privileged_user_without_a_protecting_policy_and_without_per_user_mfa_is_counted_as_uncovered()
    {
        var (graph, tenant, admin) = Arrange(); using var _g = graph;
        var result = await Collect(graph, tenant, users: 5);
        var evidence = WhatIf(result)!;
        Assert.Equal(1, evidence["evaluatedUsers"]!.GetValue<int>()); Assert.Equal(1, evidence["uncoveredUsers"]!.GetValue<int>());
        Assert.Equal(0, evidence["unconfirmedUsers"]!.GetValue<int>()); Assert.Equal(2, evidence["scenarios"]!.GetValue<int>());
        Assert.True(evidence["complete"]!.GetValue<bool>());
        Assert.Equal(2, graph.Requests.Count(r => r.Contains("POST /v1.0/identity/conditionalAccess/evaluate", StringComparison.Ordinal)));
        Assert.DoesNotContain(admin.Id.ToString(), evidence.ToJsonString());
        Assert.Equal("collected", Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-003")["collectionStatus"]!.GetValue<string>());
    }

    [Fact]
    public async Task An_enabled_applying_mfa_policy_in_every_scenario_covers_the_user()
    {
        var (graph, tenant, admin) = Arrange(); using var _g = graph;
        foreach (var app in new[] { ConditionalAccess.ExchangeOnline, ConditionalAccess.SharePointOnline })
            tenant.WhatIf[(admin.Id, app)] = new JsonArray(ConditionalAccess.WhatIfRow("enabled", true, "mfa"));
        var evidence = WhatIf(await Collect(graph, tenant, users: 5))!;
        Assert.Equal(0, evidence["uncoveredUsers"]!.GetValue<int>()); Assert.Equal(0, evidence["unconfirmedUsers"]!.GetValue<int>());
    }

    [Fact]
    public async Task One_unprotected_scenario_is_enough_and_report_only_or_non_mfa_policies_do_not_protect()
    {
        var (graph, tenant, admin) = Arrange(); using var _g = graph;
        tenant.WhatIf[(admin.Id, ConditionalAccess.ExchangeOnline)] = new JsonArray(ConditionalAccess.WhatIfRow("enabled", true, "mfa"));
        tenant.WhatIf[(admin.Id, ConditionalAccess.SharePointOnline)] = new JsonArray(
            ConditionalAccess.WhatIfRow("enabledForReportingButNotEnforced", true, "mfa"), ConditionalAccess.WhatIfRow("enabled", true, "compliantDevice"),
            ConditionalAccess.WhatIfRow("enabled", false, "mfa"));
        Assert.Equal(1, WhatIf(await Collect(graph, tenant, users: 5))!["uncoveredUsers"]!.GetValue<int>());
    }

    [Theory]
    [InlineData("enforced", 0, 0)]
    [InlineData("enabled", 0, 1)]
    [InlineData("disabled", 1, 0)]
    public async Task Per_user_mfa_decides_between_covered_unconfirmed_and_uncovered(string state, int uncovered, int unconfirmed)
    {
        var (graph, tenant, _) = Arrange(state); using var _g = graph;
        var evidence = WhatIf(await Collect(graph, tenant, users: 5))!;
        Assert.Equal(uncovered, evidence["uncoveredUsers"]!.GetValue<int>()); Assert.Equal(unconfirmed, evidence["unconfirmedUsers"]!.GetValue<int>());
    }

    [Fact]
    public async Task A_denied_simulation_makes_the_evidence_incomplete_without_failing_the_run_or_retrying()
    {
        var (graph, tenant, _) = Arrange(); using var _g = graph;
        tenant.Forbidden.Add("/identity/conditionalAccess/evaluate");
        var result = await Collect(graph, tenant, users: 5);
        Assert.Equal("completed", result.State);
        Assert.False(WhatIf(result)!["complete"]!.GetValue<bool>());
        Assert.Single(graph.Requests, r => r.Contains("POST /v1.0/identity/conditionalAccess/evaluate", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_number_of_simulated_users_is_bounded_and_unconditional_or_defaults_skip_it()
    {
        var (graph, tenant, _) = Arrange(); using var _g = graph;
        for (var i = 0; i < 3; i++)
        {
            var more = tenant.AddUser("more" + i, methods: ["#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"]);
            tenant.Assignments.Add((more.Id, GlobalAdmin, false));
        }
        Assert.Equal(2, WhatIf(await Collect(graph, tenant, users: 2))!["evaluatedUsers"]!.GetValue<int>());

        var (second, passing, _) = Arrange(); using var _s = second;
        passing.ConditionalAccessPolicies.Add(ConditionalAccess.MfaPolicy("enabled"));
        Assert.Null(WhatIf(await Collect(second, passing, users: 5)));
        Assert.DoesNotContain(second.Requests, r => r.Contains("conditionalAccess/evaluate", StringComparison.Ordinal));

        var (third, defaults, _) = Arrange(); using var _d = third;
        defaults.SecurityDefaults = true;
        Assert.Null(WhatIf(await Collect(third, defaults, users: 5)));
    }

    private static JsonNode Evidence(string simulation, bool scopeReview = false)
    {
        var policy = JsonNode.Parse($$"""{"policyId":"11111111-1111-4111-8111-111111111111","state":"enabled","allUsers":true,"allApplications":true,"excludedApplications":0,"conditions":[],"excludedUsersOutsidePolicy":1,"unresolvedExclusions":0,"allClientAppTypes":true,"grantOperator":"AND","grantControls":["mfa"],"authStrengthRequiresMfa":null{{(scopeReview ? ""","scopeDiagnostics":{"excludedPrivilegedRoleTemplateIds":["62e90394-69f5-4237-9190-012177145e10"],"includedGroupCount":0,"emptyIncludedGroupCount":0,"unresolvedIncludedGroupCount":0}""" : "")}}}""")!;
        var evidence = new JsonObject { ["securityDefaults"] = "disabled", ["conditionalAccess"] = "available", ["perUserMfa"] = null, ["mfaPolicies"] = new JsonArray(policy) };
        if (simulation.Length > 0) evidence["whatIf"] = JsonNode.Parse(simulation);
        return evidence;
    }

    private static RuleOutcome Run(JsonNode evidence)
    {
        var configuration = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
        configuration["checks"]!["M365-003"]!["assessmentMode"] = "assessed";
        var input = new RuleInput("M365-003", "test", "collected", JsonSerializer.SerializeToElement(evidence), null, DateTimeOffset.UtcNow);
        return RuleEngine.Evaluate(input, "M365-003", JsonSerializer.SerializeToElement(configuration));
    }

    [Fact]
    public void A_complete_simulated_gap_refines_the_explanation_but_the_status_stays_unknown()
    {
        var result = Run(Evidence("""{"evaluatedUsers":3,"uncoveredUsers":2,"unconfirmedUsers":0,"scenarios":6,"complete":true}""", scopeReview: true));
        Assert.Equal("unknown", result.Result); Assert.Equal("enforcement_unconfirmed", result.ReasonCode);
        Assert.Equal("m365-003.unknown.simulated_gap", result.Explanation);
        Assert.Equal("2", result.Arguments!["uncoveredUsers"]); Assert.Equal("3", result.Arguments["evaluatedUsers"]);
    }

    [Theory]
    [InlineData("""{"evaluatedUsers":3,"uncoveredUsers":2,"unconfirmedUsers":0,"scenarios":6,"complete":false}""", "m365-003.unknown.scope_review")]
    [InlineData("""{"evaluatedUsers":3,"uncoveredUsers":0,"unconfirmedUsers":3,"scenarios":6,"complete":true}""", "m365-003.unknown.scope_review")]
    [InlineData("", "m365-003.unknown.scope_review")]
    public void Incomplete_unconfirmed_or_missing_simulation_leaves_the_previous_explanation(string simulation, string explanation)
    {
        var result = Run(Evidence(simulation, scopeReview: true));
        Assert.Equal("unknown", result.Result); Assert.Equal(explanation, result.Explanation);
    }

    [Fact]
    public void Security_defaults_still_pass_whatever_the_simulation_says()
    {
        var evidence = Evidence("""{"evaluatedUsers":3,"uncoveredUsers":2,"unconfirmedUsers":0,"scenarios":6,"complete":true}""");
        evidence["securityDefaults"] = "enabled";
        Assert.Equal("pass", Run(evidence).Result);
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void The_simulated_gap_text_is_localized_filled_and_does_not_claim_a_password_only_sign_in(string language)
    {
        var text = Texts.Explanation("""{"explanation":"m365-003.unknown.simulated_gap","arguments":{"uncoveredUsers":"2","evaluatedUsers":"3"}}""", language);
        Assert.Contains("2", text); Assert.Contains("3", text);
        Assert.DoesNotContain("{", text); Assert.DoesNotContain("m365-003.", text);
    }

    private static async Task<CollectionOutcome> Collect(FakeGraph graph, FakeTenant tenant, int users)
    {
        var clock = TimeProvider.System;
        using var http = new HttpClient(graph, disposeHandler: false);
        var client = new GraphClient(http, new FakeGraphTokens(graph), new GraphLimiter(new NoDelay(), clock), clock,
            new GraphRetryPolicy { Attempts = 1 });
        using var configuration = JsonDocument.Parse(new PolicyRules(Schemas).DefaultConfiguration);
        var collector = new M365Collector(client, Schemas, new CollectorOptions { PerUserMfa = true, WhatIfPrivilegedUsers = users }, clock);
        return await collector.CollectAsync(tenant.TenantId, CollectorPolicy.From(configuration.RootElement), new HashSet<Guid>(), null,
            TestContext.Current.CancellationToken);
    }

    private sealed class NoDelay : IGraphRateStore
    {
        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int requests, CancellationToken ct) => Task.FromResult(TimeSpan.Zero);
        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }
}
