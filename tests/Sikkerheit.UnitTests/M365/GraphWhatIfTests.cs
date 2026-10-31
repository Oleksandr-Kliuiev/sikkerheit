using System.Net;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.M365;

namespace Sikkerheit.UnitTests.M365;

public sealed class GraphWhatIfTests
{
    private static readonly Guid Tenant = Guid.NewGuid();
    private static readonly Guid User = Guid.Parse("15dc174b-f34c-4588-ac45-61d6e05dce93");
    private const string PolicyA = "df9e6f15-2b60-4e78-b990-b2da33a10886";
    private const string PolicyB = "0f6a8f7a-1d2c-4d5e-8a5b-8a9c1d2e3f40";

    private static string Policy(string id, bool applies, string state = "enabled", string grant = "null", string reason = "notSet",
        string name = "CUSTOMER-NAME-CANARY") =>
        $$"""{"id":"{{id}}","displayName":"{{name}}","state":"{{state}}","policyApplies":{{(applies ? "true" : "false")}},"analysisReasons":"{{reason}}","grantControls":{{grant}}}""";

    private static string Answer(params string[] policies) => "{\"value\":[" + string.Join(',', policies) + "]}";

    [Fact]
    public async Task Request_is_one_fixed_typed_post_and_reserves_one_conditional_access_call()
    {
        var clock = new ManualClock();
        var store = new RecordingStore(clock);
        string? body = null; Uri? url = null; HttpMethod? method = null;
        using var handler = new Handler((request, _) =>
        {
            url = request.RequestUri; method = request.Method;
            body = request.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken).GetAwaiter().GetResult();
            return Response(200, Answer());
        });
        using var http = new HttpClient(handler);
        var outcome = await Client(http, store, clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, WhatIfClientApp.ExchangeActiveSync), TestContext.Current.CancellationToken);
        Assert.True(outcome.Complete); Assert.Empty(outcome.Policies);
        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("https://graph.microsoft.com/v1.0/identity/conditionalAccess/evaluate", url!.ToString());
        using var json = JsonDocument.Parse(body!);
        var root = json.RootElement;
        Assert.Equal(["signInIdentity", "signInContext", "signInConditions", "appliedPoliciesOnly"],
            root.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.Equal("#microsoft.graph.userSignIn", root.GetProperty("signInIdentity").GetProperty("@odata.type").GetString());
        Assert.Equal(User.ToString(), root.GetProperty("signInIdentity").GetProperty("userId").GetString());
        Assert.Equal("00000002-0000-0ff1-ce00-000000000000",
            root.GetProperty("signInContext").GetProperty("includeApplications")[0].GetString());
        Assert.Equal("exchangeActiveSync", root.GetProperty("signInConditions").GetProperty("clientAppType").GetString());
        Assert.True(root.GetProperty("appliedPoliciesOnly").GetBoolean());
        Assert.Equal(new[] { 1 }, store.Accepted);
    }

    [Fact]
    public async Task Only_applying_policies_are_kept_with_closed_facts_and_no_names()
    {
        var clock = new ManualClock();
        using var handler = new Handler((_, _) => Response(200, Answer(
            Policy(PolicyA, true, grant: """{"operator":"OR","builtInControls":["mfa"],"authenticationStrength":null}"""),
            Policy(PolicyB, true, "enabledForReportingButNotEnforced", """{"builtInControls":["block"]}""", "notSet, policyIsReportOnly"),
            Policy("8a1d9b7c-4f2e-4a3b-9c6d-1e2f3a4b5c6d", false))));
        using var http = new HttpClient(handler);
        var outcome = await Client(http, new RecordingStore(clock), clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.SharePointOnline, WhatIfClientApp.Browser), TestContext.Current.CancellationToken);
        Assert.True(outcome.Complete);
        Assert.Equal([Guid.Parse(PolicyA), Guid.Parse(PolicyB)], outcome.Policies.Select(p => p.PolicyId).ToArray());
        Assert.True(outcome.Policies[0].RequiresMfa); Assert.False(outcome.Policies[0].Blocks);
        Assert.True(outcome.Policies[1].Blocks); Assert.Equal("enabledForReportingButNotEnforced", outcome.Policies[1].State);
        Assert.DoesNotContain("CUSTOMER-NAME-CANARY", JsonSerializer.Serialize(outcome));
    }

    [Fact]
    public async Task Authentication_strength_requiring_mfa_counts_as_mfa()
    {
        var clock = new ManualClock();
        using var handler = new Handler((_, _) => Response(200, Answer(
            Policy(PolicyA, true, grant: """{"builtInControls":[],"authenticationStrength":{"requirementsSatisfied":"mfa"}}"""))));
        using var http = new HttpClient(handler);
        var outcome = await Client(http, new RecordingStore(clock), clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.AzureManagement, WhatIfClientApp.MobileAppsAndDesktopClients), TestContext.Current.CancellationToken);
        Assert.True(Assert.Single(outcome.Policies).RequiresMfa);
    }

    [Theory]
    [InlineData("""{"value":null}""")]
    [InlineData("""[]""")]
    [InlineData("""{"value":[null]}""")]
    [InlineData("""{"value":[{"id":"not-a-guid","state":"enabled","policyApplies":true}]}""")]
    [InlineData("""{"value":[{"id":"df9e6f15-2b60-4e78-b990-b2da33a10886","state":"surprise","policyApplies":true}]}""")]
    [InlineData("""{"value":[{"id":"df9e6f15-2b60-4e78-b990-b2da33a10886","state":"enabled","policyApplies":"yes"}]}""")]
    [InlineData("""{"value":[{"id":"df9e6f15-2b60-4e78-b990-b2da33a10886","state":"enabled","policyApplies":true,"analysisReasons":"<script>"}]}""")]
    [InlineData("""{"value":[{"id":"df9e6f15-2b60-4e78-b990-b2da33a10886","state":"enabled","policyApplies":true,"grantControls":{"builtInControls":"mfa"}}]}""")]
    [InlineData("""{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/other"}""")]
    public async Task Malformed_or_unknown_answers_are_incomplete_never_a_proof(string answer)
    {
        var clock = new ManualClock();
        using var handler = new Handler((_, _) => Response(200, answer));
        using var http = new HttpClient(handler);
        var outcome = await Client(http, new RecordingStore(clock), clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, WhatIfClientApp.Browser), TestContext.Current.CancellationToken);
        Assert.False(outcome.Complete);
        Assert.Empty(outcome.Policies);
    }

    [Fact]
    public async Task Known_policies_survive_when_a_sibling_is_unknown_but_the_outcome_is_incomplete()
    {
        var clock = new ManualClock();
        using var handler = new Handler((_, _) => Response(200, Answer(Policy(PolicyA, true), Policy(PolicyB, true, "surprise"))));
        using var http = new HttpClient(handler);
        var outcome = await Client(http, new RecordingStore(clock), clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, WhatIfClientApp.Browser), TestContext.Current.CancellationToken);
        Assert.False(outcome.Complete);
        Assert.Equal(Guid.Parse(PolicyA), Assert.Single(outcome.Policies).PolicyId);
    }

    [Fact]
    public async Task Forbidden_surfaces_as_a_graph_failure_and_throttling_waits_the_full_delay()
    {
        var clock = new ManualClock();
        using (var handler = new Handler((_, _) => Response(403, "{}")))
        using (var http = new HttpClient(handler))
        {
            var error = await Assert.ThrowsAsync<GraphException>(() => Client(http, new RecordingStore(clock), clock).EvaluateConditionalAccessAsync(
                Tenant, new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, WhatIfClientApp.Browser), TestContext.Current.CancellationToken));
            Assert.Equal(GraphFailure.Forbidden, error.Failure);
        }
        var store = new RecordingStore(clock);
        using var throttled = new Handler((_, n) => n == 1 ? Response(429, "{}", "600") : Response(200, Answer()));
        using var client = new HttpClient(throttled);
        var task = Client(client, store, clock).EvaluateConditionalAccessAsync(Tenant,
            new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, WhatIfClientApp.Browser), TestContext.Current.CancellationToken);
        Assert.Equal(1, clock.Pending);
        clock.Advance(TimeSpan.FromSeconds(599));
        Assert.False(task.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        await task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.Equal(2, throttled.Count);
        Assert.Equal(new[] { 1, 1 }, store.Accepted);
    }

    [Fact]
    public async Task Scenario_without_a_known_user_or_with_unknown_values_is_rejected_before_any_request()
    {
        var clock = new ManualClock();
        using var handler = new Handler((_, _) => Response(200, Answer()));
        using var http = new HttpClient(handler);
        var client = Client(http, new RecordingStore(clock), clock);
        foreach (var scenario in new[]
        {
            new WhatIfScenario(Guid.Empty, WhatIfApplication.ExchangeOnline, WhatIfClientApp.Browser),
            new WhatIfScenario(User, (WhatIfApplication)99, WhatIfClientApp.Browser),
            new WhatIfScenario(User, WhatIfApplication.ExchangeOnline, (WhatIfClientApp)99),
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.EvaluateConditionalAccessAsync(Tenant, scenario, TestContext.Current.CancellationToken));
        }
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.EvaluateConditionalAccessAsync(Tenant, null!, TestContext.Current.CancellationToken));
        Assert.Equal(0, handler.Count);
    }

    private static GraphClient Client(HttpClient http, RecordingStore store, ManualClock clock) =>
        new(http, new Tokens(), new GraphLimiter(store, clock), clock, new GraphRetryPolicy { Attempts = 4 });

    private static HttpResponseMessage Response(int status, string json, string? after = null)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        if (after is not null) { response.Headers.TryAddWithoutValidation("Retry-After", after); }
        return response;
    }

    private sealed class Tokens : IGraphTokenProvider
    {
        public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) => Task.FromResult("synthetic");
    }

    private sealed class Handler(Func<HttpRequestMessage, int, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public int Count { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(answer(request, ++Count));
    }

    private sealed class RecordingStore(ManualClock clock) : IGraphRateStore
    {
        public List<int> Accepted { get; } = [];
        public DateTimeOffset BlockedUntil { get; private set; } = DateTimeOffset.MinValue;

        public Task<TimeSpan> TryAcquireAsync(GraphLimit limit, Guid tenant, int requests, CancellationToken ct)
        {
            var delay = BlockedUntil - clock.GetUtcNow();
            if (delay <= TimeSpan.Zero) { Accepted.Add(requests); }
            return Task.FromResult(delay > TimeSpan.Zero ? delay : TimeSpan.Zero);
        }

        public Task DeferAsync(GraphLimit limit, Guid tenant, TimeSpan delay, CancellationToken ct)
        {
            var until = delay > DateTimeOffset.MaxValue - clock.GetUtcNow() ? DateTimeOffset.MaxValue : clock.GetUtcNow() + delay;
            BlockedUntil = until > BlockedUntil ? until : BlockedUntil;
            return Task.CompletedTask;
        }
    }
}
