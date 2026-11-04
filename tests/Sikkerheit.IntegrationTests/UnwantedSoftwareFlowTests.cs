using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Policy → signed Windows batch with WIN-015 → SYS-010 on the server, with its own observation and one finding.</summary>
public sealed class UnwantedSoftwareFlowTests(PostgresFixture postgres)
{
    [Fact]
    public async Task A_listed_program_in_the_inventory_gives_one_finding_with_the_program_named()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        var policy = await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011", "WIN-015");
            p["checks"]!["SYS-010"]!["assessmentMode"] = "assessed";
            p["checks"]!["SYS-010"]!["parameters"]!["rules"] = new JsonArray(
                new JsonObject { ["name"] = "pokerstars", ["publisher"] = null, ["severity"] = "critical" });
        });
        Assert.True(policy.Status == HttpStatusCode.Created, policy.Body.ToString());
        var agent = await host.EnrolledAsync("SYNTHETIC-WINDOWS-SOFTWARE");
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        batch["observations"] = new JsonArray(batch["observations"]!.AsArray().Where(row =>
            row!["checkId"]!.GetValue<string>() is "WIN-011" or "WIN-015").Select(row => row!.DeepClone()).ToArray());
        FakeAgent.ObservationOf(batch, "WIN-015")["evidence"] = JsonNode.Parse("""
            {"products":[{"name":"PokerStars","publisher":"PokerStars Ltd","version":"7.1","architecture":"x86","scope":"loaded_user"},
             {"name":"Microsoft Office","publisher":"Microsoft Corporation","version":"16.0","architecture":"x64","scope":"machine"}],
             "complete":true,"scope":"machine_and_loaded_users"}
            """);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var assessment = Assert.Single(await host.AssessmentsAsync("SYS-010", "current"));
        Assert.Equal(("fail", "critical"), (assessment.Result, assessment.Severity));
        Assert.Contains("unwanted.found", assessment.BasisSnapshot, StringComparison.Ordinal);
        Assert.Single(await host.FindingsAsync("SYS-010"));
    }
}
