using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class PatchQualificationFlowTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Sys003_is_assessed_from_the_verified_catalog_alone()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 28, 12, 0, 0, TimeSpan.Zero));
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, true))).Status);
        var agent = await host.EnrolledAsync();
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        var inventory = FakeAgent.ObservationOf(batch, "WIN-011")["evidence"]!;
        inventory["editionId"] = "Professional"; inventory["displayVersion"] = "22H2";
        inventory["build"] = 19045; inventory["ubr"] = 7725; inventory["architecture"] = "x64";
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var reviewPath = $"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review";
        var beforeReview = await host.Admin.GetAsync(reviewPath, "DeviceCheckReview");
        Assert.Equal(HttpStatusCode.OK, beforeReview.Status);
        Assert.True(beforeReview.Body.GetProperty("informationalOnly").GetBoolean());
        Assert.Equal("unknown", beforeReview.Body.GetProperty("software").GetProperty("status").GetString());
        foreach (var item in new[] { (Month: "2026-09", Ubr: 7725, Kb: "5122878", Date: "2026-09-08T00:00:00Z"),
                                     (Month: "2026-10", Ubr: 7807, Kb: "5126657", Date: "2026-10-13T00:00:00Z") })
        {
            Assert.Equal(HttpStatusCode.Accepted, (await host.ImportReleasesAsync(item.Month,
                new AgentHost.ReleaseEntry(19045, item.Ubr, item.Kb, "security_monthly", item.Month, item.Date))).Status);
            Assert.Equal(HttpStatusCode.OK, (await host.VerifyMonthAsync(item.Month)).Status);
        }
        await host.SweepAsync("catalog");
        // The catalog alone decides (owner decision 2026-12-01): one month behind is a warning, no attestation or ESU evidence needed.
        var current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("fail", "warning"), (current.Result, current.Severity));
    }
}
