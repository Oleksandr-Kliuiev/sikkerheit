using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

public sealed class ProtocolCompatibilityTests
{
    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.UnprocessableEntity)]
    public async Task An_old_server_gets_one_v1_retry_without_capability_fields(HttpStatusCode status)
    {
        using var f = new AgentFixture();
        f.Server.Script("/api/v1/agent/check-ins", request =>
        {
            var json = JsonNode.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!;
            return json["configSchemaVersion"]!.GetValue<int>() == 2 ? FakeServer.Problem(status, "schema_violation") : null;
        });
        await f.EnrolledAsync();
        var requests = f.Seen("/api/v1/agent/check-ins").ToArray();
        Assert.Equal(2, requests.Length);
        var old = JsonNode.Parse(requests[1].Body)!;
        Assert.Equal(1, old["configSchemaVersion"]!.GetValue<int>());
        Assert.Null(old["supportedCheckIds"]);
        Assert.Equal(AgentState.Active, f.Engine.State);
        Assert.Single(f.Server.Accepted);
    }

    [Fact]
    public async Task Even_two_schema_rejections_cannot_cause_a_retry_loop()
    {
        using var f = new AgentFixture();
        f.Server.Script("/api/v1/agent/check-ins", _ => FakeServer.Problem(HttpStatusCode.UnprocessableEntity, "schema_violation"));
        await f.EnrolledAsync();
        Assert.Equal(2, f.Count("/api/v1/agent/check-ins"));
        Assert.Empty(f.Server.Accepted);
        Assert.Single(f.Server.Devices);
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests, "rate_limited")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "temporarily_unavailable")]
    public async Task A_transient_failure_does_not_downgrade_or_repeat(HttpStatusCode status, string code)
    {
        using var f = new AgentFixture();
        f.Server.Script("/api/v1/agent/check-ins", _ => FakeServer.Problem(status, code, "60"));
        await f.EnrolledAsync();
        Assert.Equal(1, f.Count("/api/v1/agent/check-ins"));
    }
}
