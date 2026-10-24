using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.M365;

public sealed class CloudExtensionCollectorTests
{
    private static readonly Guid Tenant = Guid.NewGuid();
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly HashSet<string> Active = ["M365-008", "M365-009", "M365-010"];

    [Fact]
    public async Task Disabled_extensions_never_request_tokens_or_call_services()
    {
        using var graphHandler = new Handler(_ => throw new InvalidOperationException("No request expected"));
        using var defenderHandler = new Handler(_ => throw new InvalidOperationException("No request expected"));
        var tokens = new Tokens("graph");
        var collector = Collector(graphHandler, defenderHandler, new(), tokens, new Tokens("mde"));
        var result = await collector.CollectAsync(Tenant, Active, null, Ct);
        Assert.All(result.Modules.Values, status => Assert.Equal("skipped", status));
        Assert.Equal(3, result.Observations.Count);
        Assert.All(result.Observations, o => Assert.Equal("unavailable", o["collectionStatus"]!.GetValue<string>()));
        Assert.Equal(0, tokens.Calls + graphHandler.Count + defenderHandler.Count);
    }

    [Fact]
    public async Task Licensed_sources_use_separate_audiences_and_store_only_allowlisted_data()
    {
        using var graph = new Handler(request =>
        {
            Assert.Equal("graph-token", request.Headers.Authorization!.Parameter);
            return request.RequestUri!.AbsolutePath.Contains("secureScores", StringComparison.Ordinal)
                ? Json("""{"value":[{"createdDateTime":"2026-10-20T10:00:00Z","currentScore":70,"maxScore":100}]}""")
                : Json("""{"value":[{"id":"11111111-1111-4111-8111-111111111111","azureADDeviceId":"22222222-2222-4222-8222-222222222222","lastSyncDateTime":"2026-10-20T10:00:00Z","complianceState":"compliant","isEncrypted":true,"activationLockBypassCode":"must-not-persist","userPrincipalName":"private@example.invalid"}]}""");
        });
        using var mde = new Handler(request =>
        {
            Assert.Equal("mde-token", request.Headers.Authorization!.Parameter);
            Assert.Equal("api.security.microsoft.com", request.RequestUri!.Host);
            return Json("""{"value":[{"id":"abcdef","aadDeviceId":"22222222-2222-4222-8222-222222222222","lastSeen":"2026-10-20T10:00:00Z","healthStatus":"Active","riskScore":"Low","onboardingStatus":"Onboarded","lastIpAddress":"private-ip"}]}""");
        });
        var collector = Collector(graph, mde, Enabled(), new Tokens("graph-token"), new Tokens("mde-token"));
        var result = await collector.CollectAsync(Tenant, Active, null, Ct);
        Assert.All(result.Modules.Where(pair => pair.Key != "application_governance").Select(pair => pair.Value), status => Assert.Equal("available", status));
        Assert.Equal("skipped", result.Modules["application_governance"]);
        var text = new JsonArray(result.Observations.Select(o => (JsonNode?)o.DeepClone()).ToArray()).ToJsonString();
        Assert.DoesNotContain("must-not-persist", text);
        Assert.DoesNotContain("private@", text);
        Assert.DoesNotContain("private-ip", text);
        Assert.Equal(2, graph.Count);
        Assert.Equal(1, mde.Count);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "permission_missing", "permission_denied")]
    [InlineData(HttpStatusCode.NotFound, "partial", "partial_data")]
    public async Task Unavailable_source_and_empty_inventory_are_not_license_claims(HttpStatusCode code, string status, string reason)
    {
        using var graph = new Handler(_ => new HttpResponseMessage(code) { Content = new StringContent("{}") });
        using var mde = new Handler(_ => Json("""{"value":[]}"""));
        var result = await Collector(graph, mde, Enabled(), new Tokens("graph"), new Tokens("mde")).CollectAsync(Tenant, Active, null, Ct);
        Assert.Equal(status, result.Modules["intune_devices"]);
        Assert.Equal(reason, result.Observations.Single(o => o["checkId"]!.GetValue<string>() == "M365-008")["reasonCode"]!.GetValue<string>());
        Assert.Equal("available", result.Modules["defender_endpoint"]);
        Assert.Empty(result.Observations.Single(o => o["checkId"]!.GetValue<string>() == "M365-009")["evidence"]!["devices"]!.AsArray());
    }

    [Fact]
    public async Task Defender_never_follows_a_foreign_continuation_or_sends_it_a_token()
    {
        using var graph = new Handler(_ => Json("""{"value":[]}"""));
        using var mde = new Handler(_ => Json("""{"value":[],"@odata.nextLink":"https://evil.invalid/api/machines"}"""));
        var result = await Collector(graph, mde, Enabled(), new Tokens("g"), new Tokens("m"))
            .CollectAsync(Tenant, new HashSet<string> { "M365-009" }, null, Ct);
        Assert.Equal("partial", result.Modules["defender_endpoint"]);
        Assert.False(result.Observations.Single()["evidence"]!["complete"]!.GetValue<bool>());
        Assert.Equal(1, mde.Count);
    }

    [Theory]
    [InlineData("not-a-date")]
    [InlineData("2026-10-20")]
    [InlineData("12:00")]
    public async Task Non_iso_source_timestamps_remain_unknown(string date)
    {
        using var graph = new Handler(_ => Json($$"""{"value":[{"id":"11111111-1111-4111-8111-111111111111","lastSyncDateTime":"{{date}}","complianceState":"compliant","isEncrypted":true}]}"""));
        using var mde = new Handler(_ => Json("""{"value":[]}"""));
        var result = await Collector(graph, mde, Enabled(), new Tokens("g"), new Tokens("m"))
            .CollectAsync(Tenant, new HashSet<string> { "M365-008" }, null, Ct);
        Assert.Null(result.Observations.Single()["evidence"]!["devices"]![0]!["lastSeenAt"]);
    }

    [Fact]
    public void Token_provider_rejects_arbitrary_resource_audiences() => Assert.Throws<ArgumentException>(() =>
        new AssertionGraphTokenProvider("test", new Assertion(), "https://evil.invalid"));

    private static M365Options Enabled() => new() { IntuneEnabled = true, DefenderEndpointEnabled = true, SecureScoreEnabled = true };
    private static CloudExtensionCollector Collector(Handler graph, Handler defender, M365Options options, Tokens graphTokens, Tokens mdeTokens)
    {
        var clock = TimeProvider.System;
        var limiter = new GraphLimiter(new RateStore(), clock);
        return new(new GraphClient(new HttpClient(graph), graphTokens, limiter, clock, new GraphRetryPolicy { Attempts = 1 }),
            new DefenderEndpointClient(new HttpClient(defender), new DefenderTokens(mdeTokens), limiter, clock), options, new ContractSchemas(), clock);
    }
    private static HttpResponseMessage Json(string text) => new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
    private sealed class Tokens(string token) : IGraphTokenProvider
    {
        public int Calls { get; private set; }
        public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) { Calls++; return Task.FromResult(token); }
    }
    private sealed class Assertion : IClientAssertion
    {
        public Task<string> CreateAsync(string endpoint, CancellationToken ct) => throw new NotSupportedException();
    }
    private sealed class RateStore : IGraphRateStore
    {
        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int requests, CancellationToken ct) => Task.FromResult(TimeSpan.Zero);
        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct) => Task.CompletedTask;
    }
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        public int Count { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        { Count++; return Task.FromResult(handler(request)); }
    }
}
