using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Portable Windows scenario fixtures through real API, PostgreSQL, evaluator, history and report.</summary>
public sealed class SyntheticWindowsDatasetTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void All_five_fixtures_cover_the_current_windows_catalog_and_match_the_actual_batch_schema()
    {
        var data = SyntheticWindowsData.Load();
        Assert.True(data["synthetic"]!.GetValue<bool>());
        Assert.False(data["containsCustomerData"]!.GetValue<bool>());
        var schemas = new ContractSchemas();
        var scenarios = data["scenarios"]!.AsObject();
        Assert.Equal(5, scenarios.Count);
        foreach (var (_, batch) in scenarios)
        {
            Assert.Empty(schemas.ValidateStandalone("scan-batch.schema.json", JsonSerializer.SerializeToElement(batch)));
            var ids = batch!["observations"]!.AsArray().Select(o => o!["checkId"]!.GetValue<string>()).Order().ToArray();
            Assert.Equal(AgentPlatforms.Checks("windows").Order(), ids);
        }
    }

    [Theory]
    [InlineData("healthy")]
    [InlineData("risky")]
    [InlineData("unknown")]
    [InlineData("collector_errors")]
    [InlineData("recovered")]
    public async Task All_checks_produce_the_declared_results_in_an_exclusive_synthetic_organization(string scenario)
    {
        await using var host = await CreateAsync(assessed: true);
        var agent = await host.EnrolledAsync();
        var batch = SyntheticWindowsData.Batch(agent, scenario);
        var receipt = await agent.SubmitAsync(batch);
        Assert.Equal(HttpStatusCode.OK, receipt.Status);
        var expected = SyntheticWindowsData.Load()["expectedResults"]![scenario]!.AsObject();
        foreach (var (check, result) in expected)
        {
            var actual = Assert.Single(await host.AssessmentsAsync(check, "current"));
            Assert.True(result?.GetValue<string>() == actual.Result, $"{scenario}/{check}: expected {result?.ToJsonString() ?? "null"}, actual {actual.Result ?? "null"}");
            if (check is "WIN-011" or "WIN-015" or "WIN-036") Assert.Equal("informational", actual.AssessmentMode);
        }
        Assert.Empty(host.Factory.Graph.Requests);
    }

    [Fact]
    public async Task Risk_unknown_recovery_late_history_and_duplicate_keep_the_current_projection_and_report_consistent()
    {
        await using var host = await CreateAsync(assessed: true);
        var agent = await host.EnrolledAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(SyntheticWindowsData.Batch(agent, "risky"))).Status);
        var first = await HashesAsync(host);
        Assert.NotEmpty(await host.FindingsAsync("WIN-013"));
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(2));
        await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(SyntheticWindowsData.Batch(agent, "unknown"))).Status);
        Assert.Equal("unknown", (await host.AssessmentsAsync("WIN-013", "current"))[0].Result);
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(2));
        await agent.StartSessionAsync();
        var recovered = SyntheticWindowsData.Batch(agent, "recovered");
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(recovered)).Status);
        var repeat = await agent.SubmitAsync(recovered);
        Assert.Equal(HttpStatusCode.OK, repeat.Status);
        Assert.True(repeat.Body.GetProperty("duplicate").GetBoolean());
        var device = await host.DeviceAsync(agent.DeviceId!.Value);
        var events = await host.EventsAsync();
        var late = SyntheticWindowsData.Batch(agent, "risky", completedAt: host.Clock.GetUtcNow().AddHours(-3));
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(late)).Status);
        var after = await host.DeviceAsync(agent.DeviceId.Value);
        Assert.Equal(device.ProjectionSequence, after.ProjectionSequence);
        Assert.Equal(events, await host.EventsAsync());
        var latest = (await host.AssessmentsAsync("WIN-013", "current"))[0];
        Assert.Equal("pass", latest.Result);
        Assert.Contains(await host.AssessmentsAsync("WIN-013", "historical"), a => a.Result == "fail");
        var final = await HashesAsync(host);
        Assert.Equal(4 * AgentPlatforms.Checks("windows").Count(), final.Count);
        Assert.All(first, row => Assert.Equal(row.Value, final[row.Key]));
        Assert.Equal(4, after.LastAcceptedSequence);
        var prefix = $"/api/v1/organizations/{host.Org}";
        var history = await host.Admin.GetAsync(prefix + "/assessments?scope=all&limit=100");
        Assert.Equal(HttpStatusCode.OK, history.Status);
        var cursor = history.Body.GetProperty("nextCursor").GetString();
        var all = history.Body.GetProperty("items").EnumerateArray().Select(x => x.Clone()).ToList();
        while (cursor is not null)
        {
            var page = await host.Admin.GetAsync(prefix + "/assessments?scope=all&limit=100&cursor=" + Uri.EscapeDataString(cursor));
            Assert.Equal(HttpStatusCode.OK, page.Status);
            all.AddRange(page.Body.GetProperty("items").EnumerateArray().Select(x => x.Clone()));
            cursor = page.Body.GetProperty("nextCursor").GetString();
        }
        Assert.Equal(4 * AgentPlatforms.Checks("windows").Count(), all.Count(x => x.GetProperty("checkId").GetString()!.StartsWith("WIN-", StringComparison.Ordinal)));
        Assert.Contains(all, x => x.GetProperty("assessmentScope").GetString() == "historical"
            && x.GetProperty("checkId").GetString() == "WIN-013" && x.GetProperty("result").GetString() == "fail");
        Assert.Equal(all.Count, all.Select(x => x.GetProperty("id").GetGuid()).Distinct().Count());
        var current = await host.Admin.GetAsync(prefix + "/assessments?scope=current&limit=100");
        Assert.DoesNotContain(current.Body.GetProperty("items").EnumerateArray(), x => x.GetProperty("assessmentScope").GetString() == "historical");
        var devicePath = prefix + $"/assessments?scope=current&deviceId={agent.DeviceId:D}";
        var forDevice = await host.Admin.GetAsync(devicePath + "&limit=100");
        Assert.Equal(HttpStatusCode.OK, forDevice.Status);
        var subjects = forDevice.Body.GetProperty("items").EnumerateArray().Select(x => x.GetProperty("subject")).ToList();
        Assert.Contains(subjects, x => x.GetProperty("type").GetString() == "device");
        Assert.Contains(subjects, x => x.GetProperty("type").GetString() == "volume");
        Assert.All(subjects, x => Assert.Equal(agent.DeviceId, x.GetProperty("deviceId").GetGuid()));
        var otherDevice = prefix + $"/assessments?scope=current&deviceId={Guid.NewGuid():D}";
        Assert.Empty((await host.Admin.GetAsync(otherDevice)).Body.GetProperty("items").EnumerateArray());
        var firstPage = await host.Admin.GetAsync(devicePath + "&limit=1");
        var next = firstPage.Body.GetProperty("nextCursor").GetString();
        Assert.NotNull(next);
        var resumed = await host.Admin.GetAsync(otherDevice + "&limit=1&cursor=" + Uri.EscapeDataString(next));
        Assert.Equal(HttpStatusCode.BadRequest, resumed.Status);
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 19, 7, 0, 0, TimeSpan.Zero));
        var report = await host.Admin.PostAsync(prefix + "/reports", new
        {
            periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly",
        });
        Assert.Equal(HttpStatusCode.Accepted, report.Status);
        await host.RunJobsAsync();
        var file = await host.Admin.DownloadAsync(prefix + "/reports/" + report.Body.GetProperty("id").GetString() + "/download");
        Assert.Equal(HttpStatusCode.OK, file.Status);
        // From v15 the customer pages name the check, not its id.
        Assert.Contains(Sikkerheit.Host.Assessment.CheckNames.Name("WIN-013", "nb"), System.Net.WebUtility.HtmlDecode(file.Text), StringComparison.Ordinal);
        Assert.DoesNotContain("<script", file.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(host.Factory.Graph.Requests);
    }

    [Fact]
    public async Task Informational_mode_keeps_risky_synthetic_facts_without_assessed_results_or_findings()
    {
        await using var host = await CreateAsync(assessed: false);
        var agent = await host.EnrolledAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(SyntheticWindowsData.Batch(agent, "risky"))).Status);
        foreach (var id in AgentPlatforms.Checks("windows"))
        {
            var row = Assert.Single(await host.AssessmentsAsync(id, "current"));
            Assert.Equal("informational", row.AssessmentMode);
            Assert.Null(row.Result);
            Assert.Null(row.Severity);
        }
        Assert.Empty(await host.FindingsAsync());
    }

    [Fact]
    public async Task Invalid_fact_types_are_rejected_atomically_and_do_not_advance_sequence()
    {
        await using var host = await CreateAsync(assessed: true);
        var agent = await host.EnrolledAsync();
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        FakeAgent.ObservationOf(batch, "WIN-017")["evidence"]!["tamperProtected"] = "yes";
        var invalid = await agent.SubmitAsync(batch);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, invalid.Status);
        Assert.Equal(ProblemCodes.SchemaViolation, invalid.Code);
        Assert.Empty(await HashesAsync(host));
        Assert.Equal(0, (await host.DeviceAsync(agent.DeviceId!.Value)).LastAcceptedSequence);
    }

    private async Task<AgentHost> CreateAsync(bool assessed)
    {
        var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false";
            f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false";
            f.Settings["AteraTickets:Enabled"] = "false";
        });
        // Fixture evidence is stamped 08:00 UTC; place this synthetic server after it (not 09:00 Oslo = 07:00 UTC).
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 14, 10, 0, 0, TimeSpan.Zero));
        var revision = await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, assessed));
        Assert.True(revision.Status == HttpStatusCode.Created, revision.Body.GetRawText());
        return host;
    }

    private static async Task<Dictionary<Guid, string>> HashesAsync(AgentHost host)
    {
        await using var scope = await host.Scopes.OrganizationAsync(host.Org, Ct);
        await using var command = new NpgsqlCommand("select id,md5(row_to_json(o)::text) from observation o where source='agent'", scope.Connection, scope.Transaction);
        await using var reader = await command.ExecuteReaderAsync(Ct);
        var result = new Dictionary<Guid, string>();
        while (await reader.ReadAsync(Ct)) result.Add(reader.GetGuid(0), reader.GetString(1));
        return result;
    }
}
