using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class AgentConfigurationCompatibilityTests(PostgresFixture postgres)
{
    private const string Frozen012OpenApiSha = "3f0d853f6e08321ade6138a59200f535f06a1fc554cdf729b89ed6b03e25681d";

    private static JsonSchema FrozenSchema()
    {
        using var stream = typeof(AgentConfigurationCompatibilityTests).Assembly.GetManifestResourceStream("LegacyAgent012Configuration.json")!;
        using var document = JsonDocument.Parse(stream);
        Assert.Equal("0.3.12", document.RootElement.GetProperty("agentVersion").GetString());
        Assert.Equal(Frozen012OpenApiSha, document.RootElement.GetProperty("sourceOpenapiSha256").GetString());
        return JsonSchema.FromText(document.RootElement.GetProperty("configuration").GetRawText());
    }

    private static bool OldParserAccepts(JsonElement value) => FrozenSchema().Evaluate(value,
        new EvaluationOptions { RequireFormatValidation = true, OutputFormat = OutputFormat.List }).IsValid;

    [Fact]
    public void Frozen_012_schema_reproduces_the_original_whole_configuration_rejection()
    {
        var valid = Configuration();
        Assert.True(OldParserAccepts(JsonSerializer.SerializeToElement(valid)));
        valid["unsupportedCheckIds"] = new JsonArray("WIN-025");
        Assert.False(OldParserAccepts(JsonSerializer.SerializeToElement(valid)));
    }

    [Fact]
    public async Task Published_012_receives_a_whole_compatible_response_while_new_required_check_stays_unknown_in_quality_and_report()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PatchAsync($"/api/v1/organizations/{host.Org}", new { reportLanguage = "en" })).Status);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            SyntheticWindowsData.Configure(p, false);
            p["checks"]!["WIN-025"]!["assessmentMode"] = "assessed";
        })).Status);
        var agent = await host.EnrolledAsync("SYNTHETIC-LEGACY-012");
        var publishedIds = Enumerable.Range(1, 24).Select(i => $"WIN-{i:000}").ToArray();
        var response = await agent.CheckInAsync(body =>
        {
            body["agentVersion"] = "0.3.12";
            body["supportedCheckIds"] = new JsonArray(publishedIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            return body;
        });
        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.True(OldParserAccepts(response.Body), "The entire API response must match the unchanged published schema.");
        Assert.Equal(publishedIds, response.Body.GetProperty("activeCheckIds").EnumerateArray().Select(v => v.GetString()!));
        Assert.Empty(response.Body.GetProperty("unsupportedCheckIds").EnumerateArray());
        Assert.DoesNotContain("WIN-025", response.Body.GetRawText(), StringComparison.Ordinal);

        var quality = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/collection-quality", "CollectionQuality");
        var device = quality.Body.GetProperty("devices").EnumerateArray().Single(row => row.GetProperty("deviceId").GetGuid() == agent.DeviceId);
        Assert.Equal(AgentPlatforms.Checks("windows").Except(publishedIds).Order(), device.GetProperty("unsupportedCheckIds").EnumerateArray().Select(v => v.GetString()!));
        var (savedPolicy, _) = await host.PolicyAsync();
        Assert.Contains(savedPolicy["activeCheckIds"]!.AsArray(), row => row!.GetValue<string>() == "WIN-025");
        Assert.Equal("assessed", savedPolicy["checks"]!["WIN-025"]!["assessmentMode"]!.GetValue<string>());
        var recorded = await host.DeviceAsync(agent.DeviceId!.Value);
        Assert.Equal(publishedIds, JsonSerializer.Deserialize<string[]>(recorded.SupportedCheckIds!)!);

        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        var observations = batch["observations"]!.AsArray();
        foreach (var extra in observations.Where(row => !publishedIds.Contains(row!["checkId"]!.GetValue<string>())).ToList())
            observations.Remove(extra);
        batch["agentVersion"] = "0.3.12";
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        Assert.True((await agent.SubmitAsync(batch)).Body.GetProperty("duplicate").GetBoolean());
        await host.RunJobsAsync();

        var page = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices", "DevicePage");
        var pulse = page.Body.GetProperty("items").EnumerateArray().Single(row => row.GetProperty("id").GetGuid() == agent.DeviceId).GetProperty("health");
        Assert.Equal("0.3.12", pulse.GetProperty("version").GetString());
        Assert.Equal(JsonValueKind.Null, pulse.GetProperty("verifiedAt").ValueKind);
        Assert.Equal(JsonValueKind.String, pulse.GetProperty("supportedScanAt").ValueKind);
        Assert.Contains("WIN-025", pulse.GetProperty("missingChecks").EnumerateArray().Select(id => id.GetString()));

        var rich = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/devices?includeTimeoutHistory=true", "DevicePage");
        var projected = rich.Body.GetProperty("items").EnumerateArray().Single(row => row.GetProperty("id").GetGuid() == agent.DeviceId);
        var coverage = projected.GetProperty("latestCollection");
        Assert.True(coverage.GetProperty("matchesRequest").GetBoolean());
        Assert.Equal("0.3.12", coverage.GetProperty("agentVersion").GetString());
        Assert.Equal(publishedIds.Length, coverage.GetProperty("reported").GetInt32());
        Assert.Equal(AgentPlatforms.Checks("windows").Count(), coverage.GetProperty("expected").GetInt32());
        Assert.Equal(device.GetProperty("unsupportedCheckIds").GetRawText(), coverage.GetProperty("missingChecks").GetRawText());
        Assert.Equal(coverage.GetProperty("missingChecks").GetRawText(), coverage.GetProperty("unsupportedChecks").GetRawText());

        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        var prefix = $"/api/v1/organizations/{host.Org}/reports";
        var requested = await host.Admin.PostAsync(prefix, new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" });
        Assert.Equal(HttpStatusCode.Accepted, requested.Status); await host.RunJobsAsync();
        var id = requested.Body.GetProperty("id").GetGuid();
        var report = await host.ReadAsync(scope => scope.Db.Reports.AsNoTracking().SingleAsync(row => row.Id == id, AgentHost.Ct));
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var required = Assert.Single(snapshot.Coverage.Rows, row => row.CheckId == "WIN-025");
        Assert.Equal("required", required.Category); Assert.Equal("unknown", required.Result);
        Assert.Equal("missing_observation", required.ReasonCode); Assert.False(required.Fresh);
        Assert.True(snapshot.Coverage.Unknown >= 1);
        var download = await host.Admin.DownloadAsync(prefix+"/"+id+"/download");
        Assert.Equal(HttpStatusCode.OK, download.Status); Assert.Contains("SYNTHETIC-LEGACY-012", download.Text, StringComparison.Ordinal);
        Assert.Empty(host.Factory.Graph.Requests);

        // Optional, explicitly scoped fixture export for the read-only frozen-DLL probe. No key, token or user data.
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_CONFIG_COMPATIBILITY_EVIDENCE") is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
            var cases = new { schemaVersion = "sikkerheit-configuration-probe-cases-v1", sourceOpenapiSha256 = Frozen012OpenApiSha,
                cases = new[] { new { id = "compatible-api-response", expectedAccepted = true, configuration = response.Body },
                    new { id = "historical-unknown-unsupported-id", expectedAccepted = false,
                        configuration = JsonSerializer.SerializeToElement(JsonNode.Parse(response.Body.GetRawText())!.AsObject()
                            .SetUnsupportedForProbe()) } } };
            var path = Path.Combine(directory, "legacy-configuration-cases.json");
            await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await JsonSerializer.SerializeAsync(output, cases, cancellationToken: AgentHost.Ct);
        }
    }

    private static JsonObject Configuration() => new()
    {
        ["configSchemaVersion"] = 2, ["policyVersion"] = 1, ["activeCheckIds"] = new JsonArray("WIN-001"),
        ["scanIntervalHours"] = 24, ["checkInIntervalHours"] = 4, ["scanJitterMinutes"] = 0,
        ["maxBatchBytes"] = 262144, ["maxBufferBytes"] = 104857600, ["maxBufferDays"] = 7,
        ["lastAcceptedSequence"] = 0, ["lastAcceptedCompletedAt"] = null, ["minimumAgentVersion"] = "0.3.3",
        ["pendingScanRequestId"] = null, ["serverTime"] = "2026-10-30T00:00:00Z", ["unsupportedCheckIds"] = new JsonArray(),
    };
}

internal static class ConfigurationProbeFixture
{
    internal static JsonObject SetUnsupportedForProbe(this JsonObject configuration)
    {
        configuration["unsupportedCheckIds"] = new JsonArray("WIN-025");
        return configuration;
    }
}
