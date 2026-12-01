using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

public sealed class MfaScopeCollectorTests
{
    private const string GlobalAdmin = "62e90394-69f5-4237-9190-012177145e10";

    [Theory]
    [InlineData(false, 1, 0)]
    [InlineData(true, 0, 1)]
    public async Task Empty_and_unreadable_target_groups_are_distinct_and_role_exclusions_are_retained(bool deny, int empty, int unresolved)
    {
        using var graph = new FakeGraph(); var tenant = graph.AddTenant(); var group = Guid.NewGuid();
        var policy = ConditionalAccess.MfaPolicy("enabled", false);
        policy["conditions"]!["users"]!["includeGroups"] = new JsonArray(group.ToString());
        policy["conditions"]!["users"]!["excludeRoles"] = new JsonArray(GlobalAdmin);
        tenant.ConditionalAccessPolicies.Add(policy);
        if (deny) tenant.Forbidden.Add("/groups/");
        var result = await Collect(graph, tenant);
        var observation = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-003");
        var e = observation["evidence"]!["mfaPolicies"]![0]!["scopeDiagnostics"]!;
        Assert.Equal(empty, e["emptyIncludedGroupCount"]!.GetValue<int>());
        Assert.Equal(unresolved, e["unresolvedIncludedGroupCount"]!.GetValue<int>());
        Assert.Equal(GlobalAdmin, e["excludedPrivilegedRoleTemplateIds"]![0]!.GetValue<string>());
        Assert.DoesNotContain(group.ToString(), e.ToJsonString());
        Assert.DoesNotContain(graph.Requests, r => r.Contains("/auditLogs/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Shared_group_is_read_once_and_report_only_or_disabled_targets_are_not_read()
    {
        using var graph = new FakeGraph(); var tenant = graph.AddTenant(); var group = Guid.NewGuid();
        foreach (var state in new[] { "enabled", "enabled", "enabledForReportingButNotEnforced", "disabled" })
        {
            var policy = ConditionalAccess.MfaPolicy(state, false);
            policy["conditions"]!["users"]!["includeGroups"] = new JsonArray((state == "enabled" ? group : Guid.NewGuid()).ToString());
            tenant.ConditionalAccessPolicies.Add(policy);
        }
        await Collect(graph, tenant);
        Assert.Single(graph.Requests, r => r.Contains($"/groups/{group}/transitiveMembers", StringComparison.Ordinal));
        Assert.Single(graph.Requests, r => r.Contains("/groups/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Additional_membership_reads_are_bounded_per_run_and_the_remainder_stays_unknown()
    {
        using var graph = new FakeGraph(); var tenant = graph.AddTenant();
        var groups = Enumerable.Range(0, 101).Select(_ => Guid.NewGuid().ToString()).ToArray();
        foreach (var index in Enumerable.Range(0, 2))
        {
            var policy = ConditionalAccess.MfaPolicy("enabled", false);
            policy["conditions"]!["users"]!["includeGroups"] = new JsonArray(groups.Select(g => (JsonNode?)JsonValue.Create(g)).ToArray());
            tenant.ConditionalAccessPolicies.Add(policy);
        }
        var result = await Collect(graph, tenant);
        Assert.Equal(100, graph.Requests.Count(r => r.Contains("/groups/", StringComparison.Ordinal)));
        var observation = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-003");
        foreach (var policy in observation["evidence"]!["mfaPolicies"]!.AsArray())
        {
            var e = policy!["scopeDiagnostics"]!;
            Assert.Equal(101, e["includedGroupCount"]!.GetValue<int>());
            Assert.Equal(100, e["emptyIncludedGroupCount"]!.GetValue<int>());
            Assert.Equal(1, e["unresolvedIncludedGroupCount"]!.GetValue<int>());
        }
    }

    [Fact]
    public async Task Populated_group_is_not_empty()
    {
        using var graph = new FakeGraph(); var tenant = graph.AddTenant(); var group = Guid.NewGuid();
        tenant.GroupMembers[group] = [tenant.AddUser("member", methods: ["#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"]).Id];
        var policy = ConditionalAccess.MfaPolicy("enabled", false);
        policy["conditions"]!["users"]!["includeGroups"] = new JsonArray(group.ToString());
        tenant.ConditionalAccessPolicies.Add(policy);
        var result = await Collect(graph, tenant);
        var observation = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-003");
        var e = observation["evidence"]!["mfaPolicies"]![0]!["scopeDiagnostics"]!;
        Assert.Equal(0, e["emptyIncludedGroupCount"]!.GetValue<int>());
        Assert.Equal(0, e["unresolvedIncludedGroupCount"]!.GetValue<int>());
    }

    private static async Task<CollectionOutcome> Collect(FakeGraph graph, FakeTenant tenant)
    {
        var clock = TimeProvider.System;
        using var http = new HttpClient(graph, disposeHandler: false);
        var client = new GraphClient(http, new FakeGraphTokens(graph), new GraphLimiter(new NoDelay(), clock), clock,
            new GraphRetryPolicy { Attempts = 1 });
        var schemas = new ContractSchemas();
        using var configuration = JsonDocument.Parse(new PolicyRules(schemas).DefaultConfiguration);
        var collector = new M365Collector(client, schemas, new CollectorOptions { PerUserMfa = false }, clock);
        return await collector.CollectAsync(tenant.TenantId, CollectorPolicy.From(configuration.RootElement), new HashSet<Guid>(), null, TestContext.Current.CancellationToken);
    }

    private sealed class NoDelay : IGraphRateStore
    {
        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int requests, CancellationToken ct) => Task.FromResult(TimeSpan.Zero);
        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }
}
