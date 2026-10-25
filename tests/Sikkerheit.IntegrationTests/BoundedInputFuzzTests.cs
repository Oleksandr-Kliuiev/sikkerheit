using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class BoundedInputFuzzTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Malformed_depth_arrays_dates_and_unknown_checks_leave_intake_and_policy_unchanged()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = host.NewAgent(); await agent.EnrollOkAsync(); await agent.StartSessionAsync();
        var batch = agent.Batch(); Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var before = await Counts(host);
        var random = new Random(20261023);
        for (var n = 0; n < 64; n++)
        {
            var corrupt = batch.DeepClone().AsObject();
            corrupt["scanId"] = Guid.NewGuid().ToString(); corrupt["sequence"] = 2;
            switch (n % 8)
            {
                case 0: corrupt["observations"]![0]!["checkId"] = "WIN-999"; break;
                case 1: corrupt["completedAt"] = "9999-99-99T25:00:00Z"; break;
                case 2: corrupt["observations"]![0]!.AsObject().Remove("evidence"); break;
                case 3: corrupt["agentVersion"] = new string('9', 100 + random.Next(50)) + ".0.0"; break;
                case 4: corrupt["observations"] = new JsonArray(Enumerable.Range(0, 500).Select(_ => batch["observations"]![0]!.DeepClone()).ToArray()); break;
                case 5: corrupt["sequence"] = -random.Next(1, 1000); break;
                case 6: corrupt["observations"]![0]!["evidence"] = JsonNode.Parse("{\"unexpected\":\"\\u202e\\u0000secret-marker\"}"); break;
                default: corrupt["scanId"] = "not-a-guid-" + n; break;
            }
            var response = await agent.SubmitAsync(corrupt);
            Assert.True(response.Status is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity,
                $"seed=20261023 case={n}: {response.Status}");
            Assert.DoesNotContain("secret-marker", response.Text);
        }
        var (configuration, version) = await host.PolicyAsync();
        foreach (var raw in new[] { "null", "[]", "{", new string('[', 100) + new string(']', 100),
                     "{\"configuration\":{\"activeCheckIds\":[" + string.Join(',', Enumerable.Repeat("\"WIN-001\"", 10000)) + "]}}" })
        {
            var response = await host.Admin.SendAsync(HttpMethod.Post, $"/api/v1/organizations/{host.Org}/policy-impact", raw,
                component: null, ifMatch: $"\"{version}\"");
            Assert.True((int)response.Status is >= 400 and < 500);
            Assert.DoesNotContain("secret-marker", response.Body.ToString());
        }
        Assert.Equal(before, await Counts(host));
        Assert.Equal(1, (await host.DeviceAsync(agent.DeviceId!.Value)).LastAcceptedSequence);
    }

    [Fact]
    public async Task An_original_queued_batch_is_accepted_after_policy_expansion_and_exact_retry_stays_idempotent()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = host.NewAgent(); await agent.EnrollOkAsync(); await agent.StartSessionAsync();
        var queued = agent.Batch(policyVersion: 1);
        foreach (var id in Sikkerheit.Contracts.AgentPlatforms.Checks("windows").Skip(11)) FakeAgent.Remove(queued, id);
        await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, true));
        var result = await agent.SubmitAsync(queued);
        Assert.Equal(HttpStatusCode.OK, result.Status);
        var before = await Counts(host);
        var retry = await agent.SubmitAsync(queued);
        Assert.True(retry.Body.GetProperty("duplicate").GetBoolean());
        Assert.Equal(before, await Counts(host));
        Assert.Contains(await host.AssessmentsAsync("WIN-024", "current"), a => a.ReasonCode == "missing_observation");
    }

    private static Task<string> Counts(AgentHost host) => host.ReadAsync(async scope => string.Join('/',
        await scope.Db.Observations.CountAsync(AgentHost.Ct), await scope.Db.ScanBatches.CountAsync(AgentHost.Ct),
        await scope.Db.PolicyRevisions.CountAsync(AgentHost.Ct), await scope.Db.Assessments.CountAsync(AgentHost.Ct),
        await scope.Db.Findings.CountAsync(AgentHost.Ct)));
}
