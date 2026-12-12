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
        var diagnostics = response.Body.GetProperty("diagnostics");
        Assert.Equal(1, diagnostics.GetProperty("scans").GetInt32());
        Assert.Empty(diagnostics.GetProperty("changes").EnumerateArray());
        Assert.Equal(90000000000L, diagnostics.GetProperty("disk").GetProperty("freeBytes").GetInt64());
        var software = response.Body.GetProperty("software");
        Assert.Equal("unknown", software.GetProperty("status").GetString()); // No catalog is faked as current.
        Assert.Equal("100.0", software.GetProperty("products")[0].GetProperty("installedVersion").GetString());
        Assert.Equal(findings, (await host.FindingsAsync()).Count);
        Assert.Equal(2, await host.ReadAsync(s => s.Db.PolicyRevisions.CountAsync(Ct)));
    }

    [Fact]
    public async Task Diagnostics_compare_full_accepted_scans_for_the_requested_device_only()
    {
        await using var host = await Host();
        var agent = await Collect(host);
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(4));
        await agent.StartSessionAsync();
        var batch = SyntheticWindowsData.Batch(agent, "risky");
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var response = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review", "DeviceCheckReview");
        var diagnostics = response.Body.GetProperty("diagnostics");
        Assert.Equal(2, diagnostics.GetProperty("scans").GetInt32());
        Assert.Equal(-89000000000L, diagnostics.GetProperty("disk").GetProperty("changeBytes").GetInt64());
        var events = diagnostics.GetProperty("changes").EnumerateArray();
        Assert.Contains(events, e => e.GetProperty("kind").GetString() == "appRemoved" && e.GetProperty("item").GetString() == "Google Chrome");
        Assert.Contains(events, e => e.GetProperty("kind").GetString() == "protectionStatus");
        Assert.DoesNotContain("S-1-5-", diagnostics.GetRawText(), StringComparison.Ordinal);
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
        var app = Assert.Single(response.Body.GetProperty("diagnostics").GetProperty("applications").EnumerateArray());
        Assert.Equal("test.example.app", app.GetProperty("bundleId").GetString());
        Assert.Equal("unrated", app.GetProperty("status").GetString());
        Assert.False(review.GetProperty("currentProtectionConfirmed").GetBoolean());
        Assert.Null((await host.AssessmentsAsync("MAC-010", "current")).Single().Result);
    }

    [Fact]
    public async Task Mac_minimum_is_consistent_across_assessment_and_review_and_incomplete_lists_cannot_close_an_issue()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        static void Configure(JsonObject policy, bool duplicate)
        {
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos"));
            policy["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) policy["checks"]![id]!["assessmentMode"] = id == "MAC-014" ? "assessed" : "informational";
            var targets = new JsonArray(new JsonObject { ["bundleId"] = "test.example.App", ["minimumVersion"] = "1.10" });
            if (duplicate) targets.Add(new JsonObject { ["bundleId"] = "test.example.app", ["minimumVersion"] = "1.1" });
            policy["checks"]!["MAC-014"]!["parameters"]!["minimumVersions"] = targets;
        }
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await host.NewPolicyAsync(p => Configure(p, true))).Status);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => Configure(p, false))).Status);
        var agent = host.NewAgent("MAC-TEST");
        await agent.EnrollOkAsync(new() { Platform = "macos" });
        using var stream = typeof(DeviceCheckReviewTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var input = new StreamReader(stream);
        var observations = JsonNode.Parse(await input.ReadToEndAsync(Ct))!["observations"]!;
        async Task Submit(string version, bool complete, string result, string status)
        {
            await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(2));
            await agent.StartSessionAsync();
            var batch = agent.Batch(policyVersion: 2);
            batch["observations"] = observations.DeepClone();
            foreach (var row in batch["observations"]!.AsArray()) row!["observedAt"] = batch["completedAt"]!.DeepClone();
            var data = FakeAgent.ObservationOf(batch, "MAC-014")["evidence"]!;
            data["complete"] = complete;
            data["products"]![0]!["version"] = version;
            Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
            Assert.Equal(result, (await host.AssessmentsAsync("MAC-014", "current"))[0].Result);
            var response = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review", "DeviceCheckReview");
            var diagnostics = response.Body.GetProperty("diagnostics");
            Assert.Equal(complete, diagnostics.GetProperty("applicationsComplete").GetBoolean());
            var product = Assert.Single(diagnostics.GetProperty("applications").EnumerateArray());
            Assert.Equal(status, product.GetProperty("status").GetString());
            Assert.Equal("1.10", product.GetProperty("minimum").GetString());
        }
        await Submit("1.2", true, "fail", "outdated");
        await Submit("1.10", false, "unknown", "meets");
        Assert.Equal("open", Assert.Single(await host.FindingsAsync("MAC-014")).TechnicalState);
        await Submit("1.10", true, "pass", "meets");
        Assert.Equal("resolved", Assert.Single(await host.FindingsAsync("MAC-014")).TechnicalState);
        Assert.Equal(["pass", "unknown", "fail"], (await host.AssessmentsAsync("MAC-014", "current")).Select(a => a.Result));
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
