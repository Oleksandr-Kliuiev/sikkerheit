using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.M365;

public sealed class ApplicationGovernanceTests
{
    private const string Client = "11111111-1111-4111-8111-111111111111";
    private const string Resource = "22222222-2222-4222-8222-222222222222";
    private const string App = "33333333-3333-4333-8333-333333333333";
    private const string Role = "44444444-4444-4444-8444-444444444444";

    [Fact]
    public async Task Collects_qualified_grants_owners_and_expiry_without_secret_values()
    {
        using var handler = new Handler(false);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        Assert.True(result["complete"]!.GetValue<bool>());
        var app = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == App)!;
        Assert.Equal(1, app["ownerCount"]!.GetValue<int>());
        Assert.Contains("00000003-0000-0000-c000-000000000000:Mail.Read", app["applicationPermissions"]!.ToJsonString());
        Assert.Contains("00000003-0000-0000-c000-000000000000:Files.Read.All", app["delegatedPermissions"]!.ToJsonString());
        Assert.DoesNotContain("private-secret-canary", result.ToJsonString());
        Assert.DoesNotContain("private-owner", result.ToJsonString());
        Assert.DoesNotContain("private-hint", result.ToJsonString());
    }

    [Fact]
    public async Task A_malformed_grant_cannot_be_silently_ignored_to_prove_complete_permissions()
    {
        using var handler = new Handler(true);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        Assert.False(result["complete"]!.GetValue<bool>());
        Assert.All(result["applications"]!.AsArray(), app => Assert.False(app!["permissionsComplete"]!.GetValue<bool>()));
    }

    [Fact]
    public async Task Partial_delegated_grants_do_not_claim_complete_permissions_for_any_app()
    {
        using var handler = new Handler(false, partialGrants: true);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        Assert.False(result["complete"]!.GetValue<bool>());
        Assert.All(result["applications"]!.AsArray(), app => Assert.False(app!["permissionsComplete"]!.GetValue<bool>()));
        var client = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == App)!;
        Assert.Contains("Files.Read.All", client["delegatedPermissions"]!.ToJsonString());
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Unmatched_registration_does_not_claim_empty_complete_permissions_when_sources_are_partial(bool partialGrants, bool partialPrincipals)
    {
        using var handler = new Handler(false, partialGrants: partialGrants, partialPrincipals: partialPrincipals, unmatchedRegistration: true);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        var app = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == Role)!;
        Assert.True(app["managedLocally"]!.GetValue<bool>());
        Assert.False(app["permissionsComplete"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Malformed_owner_metadata_is_not_counted_as_an_accountable_owner()
    {
        using var handler = new Handler(false, true);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        var app = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == App)!;
        Assert.Null(app["ownerCount"]);
    }

    [Fact]
    public async Task Duplicate_owner_ids_do_not_produce_a_misleading_owner_count()
    {
        using var handler = new Handler(false, duplicateOwner: true);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        var app = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == App)!;
        Assert.Null(app["ownerCount"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Incomplete_principals_do_not_prove_observed_permissions_complete(bool duplicatePrincipal)
    {
        using var handler = new Handler(false, partialPrincipals: !duplicatePrincipal, duplicatePrincipal: duplicatePrincipal);
        using var http = new HttpClient(handler);
        var graph = new GraphClient(http, new Tokens(), new GraphLimiter(new RateStore(), TimeProvider.System), TimeProvider.System, new GraphRetryPolicy());
        var result = await new ApplicationGovernanceCollector(graph, TimeProvider.System).CollectAsync(Guid.NewGuid(), TestContext.Current.CancellationToken);
        Assert.False(result["complete"]!.GetValue<bool>());
        Assert.All(result["applications"]!.AsArray(), app => Assert.False(app!["permissionsComplete"]!.GetValue<bool>()));
        var client = result["applications"]!.AsArray().Single(a => a!["appId"]!.GetValue<string>() == App)!;
        Assert.Contains("Mail.Read", client["applicationPermissions"]!.ToJsonString());
    }

    [Fact]
    public async Task Both_checks_share_one_collection_without_sharing_mutable_evidence_or_secrets()
    {
        using var handler = new Handler(false);
        using var http = new HttpClient(handler);
        var clock = TimeProvider.System;
        var limiter = new GraphLimiter(new RateStore(), clock);
        var tokens = new Tokens();
        var graph = new GraphClient(http, tokens, limiter, clock, new GraphRetryPolicy());
        var collector = new CloudExtensionCollector(graph, new DefenderEndpointClient(http, new DefenderTokens(tokens), limiter, clock),
            new M365Options { ApplicationGovernanceEnabled = true }, new ContractSchemas(), clock,
            new ApplicationGovernanceCollector(graph, clock));
        var result = await collector.CollectAsync(Guid.NewGuid(), new HashSet<string> { "M365-011", "M365-012" }, null,
            TestContext.Current.CancellationToken);
        Assert.Equal("available", result.Modules["application_governance"]);
        Assert.Equal(2, result.Observations.Count);
        var permissions = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-011");
        var lifecycle = Assert.Single(result.Observations, o => o["checkId"]!.GetValue<string>() == "M365-012");
        Assert.Equal("collected", permissions["collectionStatus"]!.GetValue<string>());
        Assert.Equal("collected", lifecycle["collectionStatus"]!.GetValue<string>());
        Assert.Equal(permissions["evidence"]!.ToJsonString(), lifecycle["evidence"]!.ToJsonString());
        Assert.DoesNotContain("private-secret-canary", permissions.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("private-owner", permissions.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal(6, handler.Count);
        permissions["evidence"]!["complete"] = false;
        Assert.True(lifecycle["evidence"]!["complete"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Denied_application_source_marks_both_checks_unavailable_without_retrying_collection()
    {
        using var handler = new Handler(false, forbidden: true);
        using var http = new HttpClient(handler);
        var clock = TimeProvider.System;
        var limiter = new GraphLimiter(new RateStore(), clock);
        var tokens = new Tokens();
        var graph = new GraphClient(http, tokens, limiter, clock, new GraphRetryPolicy { Attempts = 1 });
        var collector = new CloudExtensionCollector(graph, new DefenderEndpointClient(http, new DefenderTokens(tokens), limiter, clock),
            new M365Options { ApplicationGovernanceEnabled = true }, new ContractSchemas(), clock,
            new ApplicationGovernanceCollector(graph, clock));
        var result = await collector.CollectAsync(Guid.NewGuid(), new HashSet<string> { "M365-011", "M365-012" }, null,
            TestContext.Current.CancellationToken);
        Assert.Equal("permission_missing", result.Modules["application_governance"]);
        Assert.Equal(2, result.Observations.Count);
        Assert.All(result.Observations, o =>
        {
            Assert.Equal("unavailable", o["collectionStatus"]!.GetValue<string>());
            Assert.Equal("permission_denied", o["reasonCode"]!.GetValue<string>());
            Assert.Null(o["evidence"]);
        });
        Assert.Equal(1, handler.Count);
    }

    private sealed class Handler(bool malformed, bool badOwner = false, bool forbidden = false, bool partialGrants = false,
        bool partialPrincipals = false, bool unmatchedRegistration = false, bool duplicateOwner = false,
        bool duplicatePrincipal = false) : HttpMessageHandler
    {
        public int Count { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Count++;
            if (forbidden) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("{}") });
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("graph.microsoft.com", request.RequestUri!.Host);
            var path = request.RequestUri.AbsolutePath;
            var items = path switch
            {
                "/v1.0/servicePrincipals" => new JsonArray(
                    JsonNode.Parse($$"""{"id":"{{Client}}","appId":"{{App}}","accountEnabled":true,"appRoles":[],"oauth2PermissionScopes":[]}"""),
                    JsonNode.Parse($$"""{"id":"{{Resource}}","appId":"00000003-0000-0000-c000-000000000000","accountEnabled":true,"appRoles":[{"id":"{{Role}}","value":"Mail.Read"}],"oauth2PermissionScopes":[]}""")),
                "/v1.0/applications" => new JsonArray(JsonNode.Parse($$"""
                    {"id":"{{App}}","appId":"{{App}}","keyCredentials":[],"passwordCredentials":[
                     {"keyId":"{{Role}}","endDateTime":"2026-10-30T00:00:00Z","secretText":"private-secret-canary","hint":"private-hint"}]}
                    """)),
                "/v1.0/oauth2PermissionGrants" => new JsonArray(JsonNode.Parse($$"""{"clientId":"{{(malformed ? "invalid" : Client)}}","resourceId":"{{Resource}}","scope":"Files.Read.All"}""")),
                $"/v1.0/servicePrincipals/{Client}/appRoleAssignments" => new JsonArray(JsonNode.Parse($$"""{"resourceId":"{{Resource}}","appRoleId":"{{Role}}"}""")),
                $"/v1.0/applications/{App}/owners" => new JsonArray(JsonNode.Parse($$"""{"id":"{{(badOwner ? "invalid" : Client)}}","displayName":"private-owner"}""")),
                _ => new JsonArray(),
            };
            if (unmatchedRegistration && path == "/v1.0/applications")
                items.Add(JsonNode.Parse($$"""{"id":"{{Role}}","appId":"{{Role}}","keyCredentials":[],"passwordCredentials":[]}"""));
            if ((duplicateOwner && path == $"/v1.0/applications/{App}/owners") ||
                (duplicatePrincipal && path == "/v1.0/servicePrincipals")) items.Add(items[0]!.DeepClone());
            var body = new JsonObject { ["value"] = items };
            if ((partialGrants && path == "/v1.0/oauth2PermissionGrants") || (partialPrincipals && path == "/v1.0/servicePrincipals"))
                body["@odata.nextLink"] = "https://invalid.example/next";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString()) });
        }
    }
    private sealed class Tokens : IGraphTokenProvider
    { public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) => Task.FromResult("synthetic"); }
    private sealed class RateStore : IGraphRateStore
    {
        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int cost, CancellationToken ct) => Task.FromResult(TimeSpan.Zero);
        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }
}
