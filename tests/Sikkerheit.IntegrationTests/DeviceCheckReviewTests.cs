using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class DeviceCheckReviewTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<AgentHost> Host()
    {
        var host = await AgentHost.StartAsync(postgres);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, false))).Status);
        return host;
    }

    private static async Task<FakeAgent> Collect(AgentHost host)
    {
        var agent = await host.EnrolledAsync();
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        var software = FakeAgent.ObservationOf(batch, "WIN-015");
        software["evidence"] = JsonNode.Parse("""{"products":[{"name":"Google Chrome","publisher":"Google LLC","version":"100.0","architecture":"unknown","scope":"machine"}],"complete":true,"scope":"machine_and_loaded_users"}""");
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        return agent;
    }

    [Fact]
    public async Task Reader_can_review_signed_current_facts_without_creating_a_finding_or_policy_revision()
    {
        await using var host = await Host();
        var agent = await Collect(host);
        var findings = (await host.FindingsAsync()).Count;
        var reader = await StaffClient.SignInAsync(host.Factory, "Reader");
        var response = await reader.GetAsync($"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review", "DeviceCheckReview");
        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.True(response.Body.GetProperty("informationalOnly").GetBoolean());
        var software = response.Body.GetProperty("software");
        Assert.Equal("unknown", software.GetProperty("status").GetString()); // No catalog is faked as current.
        Assert.Equal("100.0", software.GetProperty("products")[0].GetProperty("installedVersion").GetString());
        Assert.Equal(findings, (await host.FindingsAsync()).Count);
        Assert.Equal(2, await host.ReadAsync(s => s.Db.PolicyRevisions.CountAsync(Ct)));
    }

    [Fact]
    public async Task Existing_mac_batch_and_extended_mac_batch_are_both_accepted()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).ToArray();
            p["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) p["checks"]![id]!["assessmentMode"] = "informational";
        })).Status);
        var agent = host.NewAgent("MAC-LAB");
        await agent.EnrollOkAsync(new() { Platform = "macos" }); await agent.StartSessionAsync();
        using var stream = typeof(DeviceCheckReviewTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var reader = new StreamReader(stream);
        var observations = JsonNode.Parse(await reader.ReadToEndAsync(Ct))!["observations"]!;
        JsonObject Batch(bool extended)
        {
            var batch = agent.Batch(policyVersion: 2);
            batch["observations"] = observations.DeepClone();
            foreach (var item in batch["observations"]!.AsArray()) item!["observedAt"] = batch["completedAt"]!.DeepClone();
            if (extended)
            {
                var evidence = FakeAgent.ObservationOf(batch, "MAC-010")["evidence"]!;
                evidence["configurationBundleVersion"] = "5368"; evidence["payloadBundleVersion"] = "170";
            }
            return batch;
        }
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(Batch(false))).Status);
        var extended = await agent.SubmitAsync(Batch(true));
        Assert.True(extended.Status == HttpStatusCode.OK, extended.Text);
        var invalid = Batch(true);
        FakeAgent.ObservationOf(invalid, "MAC-010")["evidence"]!["configurationBundleVersion"] = "invalid";
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await agent.SubmitAsync(invalid)).Status);
    }

    [Fact]
    public async Task New_optional_bundle_fields_survive_signed_ingest_without_becoming_receipt_or_protection()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var policy = await host.NewPolicyAsync(p =>
        {
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).ToArray();
            p["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) p["checks"]![id]!["assessmentMode"] = "informational";
        });
        Assert.True(policy.Status == HttpStatusCode.Created, policy.Body.ToString());
        var agent = host.NewAgent("MAC-LAB");
        await agent.EnrollOkAsync(new() { Platform = "macos" }); await agent.StartSessionAsync();
        using var stream = typeof(DeviceCheckReviewTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var input = new StreamReader(stream);
        var batch = agent.Batch(policyVersion: 2);
        batch["observations"] = JsonNode.Parse(await input.ReadToEndAsync(Ct))!["observations"]!.DeepClone();
        foreach (var row in batch["observations"]!.AsArray()) row!["observedAt"] = batch["completedAt"]!.DeepClone();
        var evidence = FakeAgent.ObservationOf(batch, "MAC-010")["evidence"]!;
        evidence["configurationVersion"] = null; evidence["payloadVersion"] = null;
        evidence["configurationBundleVersion"] = "5368"; evidence["payloadBundleVersion"] = "170";
        var submitted = await agent.SubmitAsync(batch);
        Assert.True(submitted.Status == HttpStatusCode.OK, submitted.Text);
        var response = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review", "DeviceCheckReview");
        var review = response.Body.GetProperty("xProtect");
        Assert.Equal("5368", review.GetProperty("configurationBundleVersion").GetString());
        Assert.Equal(System.Text.Json.JsonValueKind.Null, review.GetProperty("configurationReceiptVersion").ValueKind);
        Assert.False(review.GetProperty("currentProtectionConfirmed").GetBoolean());
        Assert.Null((await host.AssessmentsAsync("MAC-010", "current")).Single().Result);
    }

    [Fact]
    public async Task Cross_customer_or_missing_device_is_not_readable()
    {
        await using var host = await Host();
        var agent = await Collect(host);
        var other = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "en" });
        var org = other.Body.GetProperty("id").GetGuid();
        var result = await host.Admin.GetAsync($"/api/v1/organizations/{org}/devices/{agent.DeviceId}/check-review");
        Assert.Equal(HttpStatusCode.NotFound, result.Status);
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("clock")]
    [InlineData("not_full")]
    [InlineData("not_projection")]
    public async Task Invalid_registration_or_projection_does_not_leak_a_comparable_inventory(string scenario)
    {
        await using var host = await Host();
        var agent = await Collect(host);
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, Ct))
        {
            var sql = scenario switch
            {
                "revoked" => "update device set status='revoked',revoked_at=now()",
                "clock" => "update scan_batch set clock_inconsistent=true",
                "not_full" => "update scan_batch set is_full=false",
                _ => "update scan_batch set replaced_projection=false",
            };
            await using var command = new NpgsqlCommand(sql, scope.Connection, scope.Transaction);
            await command.ExecuteNonQueryAsync(Ct); await scope.CommitAsync(Ct);
        }
        var response = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review", "DeviceCheckReview");
        Assert.Equal("unavailable", response.Body.GetProperty("software").GetProperty("status").GetString());
        Assert.Equal(0, response.Body.GetProperty("software").GetProperty("products").GetArrayLength());
    }
}
