using System.Text.Json;
using System.Text.Json.Nodes;
using System.Net;
using Json.Schema;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

public sealed class ConfigurationCompatibilityTests
{
    [Fact]
    public async Task Old_active_list_does_not_rewrite_or_discard_a_pending_new_check_batch()
    {
        using var f = new AgentFixture(version: "0.3.13");
        f.Server.Script("/api/v1/agent/scans", _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await f.EnrolledAsync();
        var pending = Assert.Single(f.Buffer.All());
        using var batch = JsonDocument.Parse(pending.Body);
        Assert.Contains(batch.RootElement.GetProperty("observations").EnumerateArray(), row => row.GetProperty("checkId").GetString() == "WIN-025");
        var oldIds = Enumerable.Range(1, 24).Select(i => $"WIN-{i:000}").ToArray();
        f.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray(oldIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.Equal(oldIds, f.Engine.Configuration!.ActiveCheckIds);
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body);
        f.Restart();
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body);
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_AGENT_ROLLBACK_EVIDENCE") is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
            using var output = new FileStream(Path.Combine(directory, "pending-new-check-batch.json"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            output.Write(pending.Body);
        }
    }

    [Fact]
    public async Task Published_server_accepts_new_check_in_and_old_active_list_never_collects_the_new_check()
    {
        using var f = new AgentFixture(version: "0.3.13");
        var oldIds = Enumerable.Range(1, 24).Select(i => $"WIN-{i:000}").ToArray();
        f.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray(oldIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        await f.EnrolledAsync(); f.Advance(TimeSpan.FromHours(25)); await f.StepAsync(5);
        Assert.False(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(oldIds, f.Engine.Configuration!.ActiveCheckIds);
        using var stream = typeof(ConfigurationCompatibilityTests).Assembly.GetManifestResourceStream("LegacyAgent012Configuration.json")!;
        using var frozen = JsonDocument.Parse(stream);
        Assert.Equal("3f0d853f6e08321ade6138a59200f535f06a1fc554cdf729b89ed6b03e25681d",
            frozen.RootElement.GetProperty("sourceOpenapiSha256").GetString());
        var schema = JsonSchema.FromText(frozen.RootElement.GetProperty("checkIn").GetRawText());
        var requests = f.Seen("/api/v1/agent/check-ins").ToArray();
        Assert.NotEmpty(requests);
        foreach (var request in requests)
        {
            var body = JsonSerializer.SerializeToElement(request.Json);
            Assert.Equal("0.3.13", body.GetProperty("agentVersion").GetString());
            Assert.Contains(body.GetProperty("supportedCheckIds").EnumerateArray(), id => id.GetString() == "WIN-025");
            Assert.True(schema.Evaluate(body, new EvaluationOptions { RequireFormatValidation = true }).IsValid,
                "The whole new CheckIn must match the exact published server schema.");
        }
        Assert.NotEmpty(f.Server.Accepted); Assert.Empty(f.Server.SchemaViolations);
        Assert.All(f.Server.Accepted, batch => Assert.All(batch["observations"]!.AsArray(), row =>
            Assert.Contains(row!["checkId"]!.GetValue<string>(), oldIds)));
    }

    [Fact]
    public async Task Future_unsupported_ids_are_bounded_metadata_and_never_become_observations_even_after_restart()
    {
        using var f = new AgentFixture();
        f.Server.ConfigurationOverrides["unsupportedCheckIds"] = new JsonArray("WIN-999", "MAC-999", "LIN-999");
        await f.EnrolledAsync();
        Assert.False(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(new[] { "WIN-999", "MAC-999", "LIN-999" }, f.Engine.Configuration!.UnsupportedCheckIds);
        f.Restart();
        Assert.Equal(new[] { "WIN-999", "MAC-999", "LIN-999" }, f.Engine.Configuration!.UnsupportedCheckIds);
        f.Advance(TimeSpan.FromHours(25)); await f.StepAsync(5);
        Assert.Empty(f.Server.SchemaViolations);
        Assert.NotEmpty(f.Server.Accepted);
        var implemented = AgentPlatforms.Checks("windows").ToHashSet(StringComparer.Ordinal);
        Assert.All(f.Server.Accepted, batch => Assert.All(batch["observations"]!.AsArray(), row =>
            Assert.Contains(row!["checkId"]!.GetValue<string>(), implemented)));
    }

    [Theory]
    [InlineData("[\"WIN-999\",\"WIN-999\"]")]
    [InlineData("[\"WIN-1000\"]")]
    [InlineData("[\"WIN-99\"]")]
    [InlineData("[\"SYS-999\"]")]
    [InlineData("[\"WIN-999/../x\"]")]
    [InlineData("[\"WIN-999\\n\"]")]
    [InlineData("[null]")]
    [InlineData("[7]")]
    [InlineData("[{}]")]
    public async Task Malformed_duplicate_or_unbounded_unsupported_metadata_rejects_the_whole_configuration(string raw)
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var before = f.Engine.Configuration;
        f.Server.ConfigurationOverrides["unsupportedCheckIds"] = JsonNode.Parse(raw);
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.True(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(before, f.Engine.Configuration);
    }

    [Fact]
    public async Task One_hundred_future_metadata_ids_are_accepted_but_the_next_one_is_not()
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var ids = Enumerable.Range(100, 100).Select(i => "WIN-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture)).ToArray();
        f.Server.ConfigurationOverrides["unsupportedCheckIds"] = new JsonArray(ids.Select(i => (JsonNode?)JsonValue.Create(i)).ToArray());
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.False(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(ids, f.Engine.Configuration!.UnsupportedCheckIds);
        var before = f.Engine.Configuration;
        f.Server.ConfigurationOverrides["unsupportedCheckIds"]!.AsArray().Add("WIN-200");
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.True(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(before, f.Engine.Configuration);
    }

    [Theory]
    [InlineData("activeCheckIds", "[\"WIN-999\"]")]
    [InlineData("activeCheckIds", "[\"MAC-001\"]")]
    [InlineData("scanIntervalHours", "0")]
    [InlineData("configSchemaVersion", "1")]
    [InlineData("command", "\"not-an-agent-command\"")]
    public async Task Opaque_metadata_does_not_loosen_active_ids_platform_parameters_or_unknown_fields(string field, string raw)
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var before = f.Engine.Configuration;
        f.Server.ConfigurationOverrides["unsupportedCheckIds"] = new JsonArray("WIN-999");
        f.Server.ConfigurationOverrides[field] = JsonNode.Parse(raw);
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.True(f.State.GetBool(StateKeys.ConfigRejected));
        Assert.Equal(before, f.Engine.Configuration);
        Assert.All(f.Server.Accepted, batch => Assert.DoesNotContain(batch["observations"]!.AsArray(), row =>
            row!["checkId"]!.GetValue<string>() == "WIN-999"));
    }
}
