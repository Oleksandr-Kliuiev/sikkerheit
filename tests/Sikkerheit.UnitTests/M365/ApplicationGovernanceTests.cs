using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.Host.M365;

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

    private sealed class Handler(bool malformed, bool badOwner = false) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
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
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new JsonObject { ["value"] = items }.ToJsonString()) });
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
