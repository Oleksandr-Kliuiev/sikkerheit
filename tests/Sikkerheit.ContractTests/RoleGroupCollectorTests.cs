using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

public sealed class RoleGroupCollectorTests
{
    private const string Admin = "62e90394-69f5-4237-9190-012177145e10";
    private const string Reader = "f2ef992c-3afb-46b9-b7cf-a126ee74c451";

    [Fact]
    public async Task Missing_group_is_checked_against_every_local_user_once_for_all_roles()
    {
        using var graph = new FakeGraph();
        var tenant = graph.AddTenant();
        var missing = MissingGroup(tenant);
        tenant.Assignments.Add((missing, Reader, true));
        tenant.UsersPageSize = 7;
        for (var i = 0; i < 21; i++) AddUser(tenant, $"member{i}");
        var guest = AddUser(tenant, "guest", guest: true);
        var disabled = AddUser(tenant, "disabled", enabled: false);
        tenant.ExtraResponses[Membership(guest)] = Groups(missing);
        tenant.ExtraResponses[Membership(disabled)] = Groups(missing);

        var result = await Collect(graph, tenant);
        Assert.Equal("available", result.Modules["roles"]);
        Assert.Single(graph.Requests, r => r.Contains($"/groups/{missing}/transitiveMembers", StringComparison.Ordinal));
        Assert.Single(graph.Requests, r => r.StartsWith("GET /v1.0/groups?", StringComparison.Ordinal));
        var admins = Evidence(result);
        Assert.Equal(guest.ToString(), admins["globalAdminUserIds"]![0]!.GetValue<string>());
        Assert.Equal(disabled.ToString(), admins["disabledGlobalAdminUserIds"]![0]!.GetValue<string>());
        Assert.Equal(0, admins["unresolvedGroupAssignments"]!.GetValue<int>());
        Assert.Contains(guest, result.PrivilegedUserIds);
        Assert.DoesNotContain(missing.ToString(), JsonSerializer.Serialize(result.Observations));
    }

    [Fact]
    public async Task Unaddressable_assignment_with_no_local_members_does_not_hide_direct_roles()
    {
        using var graph = new FakeGraph();
        var tenant = graph.AddTenant();
        MissingGroup(tenant);
        var direct = AddUser(tenant, "admin");
        tenant.Assignments.Add((direct, Admin, false));
        var result = await Collect(graph, tenant);
        Assert.Equal("available", result.Modules["roles"]);
        Assert.Equal(direct.ToString(), Evidence(result)["globalAdminUserIds"]![0]!.GetValue<string>());
        Assert.Equal(0, Evidence(result)["unresolvedGroupAssignments"]!.GetValue<int>());
    }

    [Theory]
    [InlineData("user-denied")]
    [InlineData("user-page")]
    [InlineData("invalid-id")]
    [InlineData("invalid-groups")]
    [InlineData("missing-user")]
    [InlineData("groups-denied")]
    [InlineData("local-group")]
    [InlineData("no-users")]
    [InlineData("users-incomplete")]
    public async Task Incomplete_reverse_coverage_never_proves_removal(string failure)
    {
        using var graph = new FakeGraph();
        var tenant = graph.AddTenant();
        var group = MissingGroup(tenant);
        var previous = Guid.NewGuid();
        if (failure != "no-users")
        {
            previous = AddUser(tenant, "previous");
            var user = AddUser(tenant, "unreadable", enabled: false);
            var path = Membership(user);
            switch (failure)
            {
                case "user-denied": tenant.Forbidden.Add(path); break;
                case "user-page": tenant.ExtraResponses[path] = Unfinished(); break;
                case "invalid-id": tenant.ExtraResponses[path] = new JsonObject { ["value"] = new JsonArray(new JsonObject()) }; break;
                case "invalid-groups": tenant.ExtraResponses["/groups"] = Unfinished(); break;
                case "missing-user": tenant.ExtraResponses.Remove(path); break;
                case "groups-denied": tenant.Forbidden.Add("/groups"); break;
                case "local-group": tenant.ExtraResponses["/groups"] = Groups(group); break;
                case "users-incomplete": tenant.ExtraResponses["/users"] = Unfinished(); break;
            }
        }
        var result = await Collect(graph, tenant, previous);
        Assert.Equal("partial", result.Modules["roles"]);
        Assert.Equal(1, Evidence(result)["unresolvedGroupAssignments"]!.GetValue<int>());
        if (failure is not ("no-users" or "users-incomplete"))
        {
            var previousRole = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-002");
            Assert.Equal("partial_data", previousRole["reasonCode"]!.GetValue<string>());
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_readable_or_denied_group_never_uses_the_404_fallback(bool denied)
    {
        using var graph = new FakeGraph();
        var tenant = graph.AddTenant();
        var group = Guid.NewGuid();
        tenant.Assignments.Add((group, Admin, true));
        tenant.Assignments.Add((group, Reader, true));
        tenant.GroupMembers[group] = [AddUser(tenant, "admin")];
        if (denied) tenant.Forbidden.Add("/groups/");
        var result = await Collect(graph, tenant);
        Assert.Equal(denied ? "partial" : "available", result.Modules["roles"]);
        Assert.Equal(denied ? 1 : 0, Evidence(result)["unresolvedGroupAssignments"]!.GetValue<int>());
        Assert.Single(graph.Requests, r => r.Contains($"/groups/{group}/", StringComparison.Ordinal));
        Assert.DoesNotContain(graph.Requests, r => r.StartsWith("GET /v1.0/groups?", StringComparison.Ordinal));
    }

    private static JsonNode Evidence(CollectionOutcome result) =>
        Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-005")["evidence"]!;

    private static Guid MissingGroup(FakeTenant tenant)
    {
        var group = Guid.NewGuid();
        tenant.Assignments.Add((group, Admin, true));
        tenant.MissingRoleGroups.Add(group);
        tenant.ExtraResponses["/groups"] = Groups();
        return group;
    }

    private static Guid AddUser(FakeTenant tenant, string name, bool guest = false, bool enabled = true)
    {
        var id = tenant.AddUser(name, enabled, guest ? "Guest" : "Member", "fido2").Id;
        tenant.ExtraResponses[Membership(id)] = Groups();
        return id;
    }

    private static string Membership(Guid id) => $"/users/{id}/transitiveMemberOf?$select=id";
    private static JsonObject Groups(params Guid[] ids) => new()
    {
        ["value"] = new JsonArray(ids.Select(id => (JsonNode)new JsonObject { ["id"] = id.ToString() }).ToArray()),
    };
    private static JsonObject Unfinished() => new()
    {
        ["value"] = new JsonArray(), ["@odata.nextLink"] = "https://example.invalid/next",
    };

    private static async Task<CollectionOutcome> Collect(FakeGraph graph, FakeTenant tenant, params Guid[] previous)
    {
        var clock = TimeProvider.System;
        using var http = new HttpClient(graph, disposeHandler: false);
        var client = new GraphClient(http, new FakeGraphTokens(graph), new GraphLimiter(new NoDelay(), clock), clock,
            new GraphRetryPolicy { Attempts = 1 });
        var schemas = new ContractSchemas();
        using var configuration = JsonDocument.Parse(new PolicyRules(schemas).DefaultConfiguration);
        var collector = new M365Collector(client, schemas, new CollectorOptions { PerUserMfa = false }, clock);
        return await collector.CollectAsync(tenant.TenantId, CollectorPolicy.From(configuration.RootElement),
            previous.ToHashSet(), null, TestContext.Current.CancellationToken);
    }

    private sealed class NoDelay : IGraphRateStore
    {
        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int requests, CancellationToken ct) =>
            Task.FromResult(TimeSpan.Zero);
        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }
}
