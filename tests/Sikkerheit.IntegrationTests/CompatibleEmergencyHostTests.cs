using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

// A current-compatible emergency Host with managed execution disabled, not a rollback to the old .12 Host.
public sealed class CompatibleEmergencyHostTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Managed_disabled_host_keeps_legacy_configuration_and_acknowledges_exact_new_batches_without_losing_history()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["ExternalChecks:Managed:Enabled"] = "false";
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        var capabilities = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/external-checks/managed-profiles");
        Assert.Equal(HttpStatusCode.OK, capabilities.Status);
        Assert.False(capabilities.Body.GetProperty("enabled").GetBoolean());
        Assert.Empty(capabilities.Body.GetProperty("profiles").EnumerateArray());
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011", "WIN-025");
            p["checks"]!["WIN-025"]!["assessmentMode"] = "assessed";
        })).Status);
        var agent = await host.EnrolledAsync("SYNTHETIC-COMPATIBLE-EMERGENCY");
        var config = await LegacyCheckIn(agent);
        AssertLegacyWholeConfiguration(config.Body);
        Assert.Equal(new[] { "WIN-011" }, config.Body.GetProperty("activeCheckIds").EnumerateArray().Select(x => x.GetString()!));
        Assert.DoesNotContain("WIN-025", config.Body.GetRawText(), StringComparison.Ordinal);
        var quality = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/collection-quality", "CollectionQuality");
        Assert.Equal(new[] { "WIN-025" }, quality.Body.GetProperty("devices")[0].GetProperty("unsupportedCheckIds").EnumerateArray().Select(x => x.GetString()!));

        var current = Batch(agent, "healthy");
        var firstBytes = Encoding.UTF8.GetBytes(current.ToJsonString());
        AssertFrozen012Rejects(firstBytes);
        var currentId = current["scanId"]!.GetValue<string>();
        var accepted = await agent.SubmitRawAsync(firstBytes, currentId);
        AssertReceipt(accepted, currentId, current["sequence"]!.GetValue<long>(), false);
        var healthy = Assert.Single(await host.AssessmentsAsync("WIN-025", "current"));
        Assert.Equal("pass", healthy.Result); Assert.Equal(2, healthy.SourcePolicyVersion);
        Assert.Equal(2, healthy.EvaluatedPolicyVersion);
        var storedCurrent = await host.ReadAsync(s => s.Db.ScanBatches.AsNoTracking().SingleAsync(b => b.ScanId == Guid.Parse(currentId), AgentHost.Ct));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(firstBytes)), storedCurrent.PayloadHash.ToLowerInvariant());

        // A policy/configuration change cannot relabel or discard a retained batch from policy2.
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["activeCheckIds"] = new JsonArray("WIN-011"))).Status);
        AssertLegacyWholeConfiguration((await LegacyCheckIn(agent)).Body);
        var older = Batch(agent, "risky", DateTimeOffset.Parse(current["completedAt"]!.GetValue<string>()).AddHours(-1));
        var historyId = older["scanId"]!.GetValue<string>(); var historyBytes = Encoding.UTF8.GetBytes(older.ToJsonString());
        AssertFrozen012Rejects(historyBytes);
        var receipt = await agent.SubmitRawAsync(historyBytes, historyId);
        AssertReceipt(receipt, historyId, older["sequence"]!.GetValue<long>(), false);
        var duplicate = await agent.SubmitRawAsync(historyBytes, historyId);
        AssertReceipt(duplicate, historyId, older["sequence"]!.GetValue<long>(), true);
        var history = Assert.Single(await host.AssessmentsAsync("WIN-025", "historical"));
        Assert.Equal("fail", history.Result); Assert.Equal(2, history.SourcePolicyVersion); Assert.Equal(2, history.EvaluatedPolicyVersion);
        var storedHistory = await host.ReadAsync(s => s.Db.ScanBatches.AsNoTracking().SingleAsync(b => b.ScanId == Guid.Parse(historyId), AgentHost.Ct));
        Assert.False(storedHistory.ReplacedProjection);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(historyBytes)), storedHistory.PayloadHash.ToLowerInvariant());
        var facts = await host.ReadAsync(s => s.Db.Observations.AsNoTracking().Where(o => o.CheckId == "WIN-025").ToListAsync(AgentHost.Ct));
        Assert.Equal(2, facts.Count); Assert.Contains(facts, o => o.Id == healthy.ObservationId);
        Assert.True(JsonNode.DeepEquals(FakeAgent.ObservationOf(older, "WIN-025")["evidence"],
            JsonNode.Parse(facts.Single(o => o.ScanBatchId == storedHistory.Id).Evidence!)));
        Assert.Equal(2, await host.ReadAsync(s => s.Db.ScanBatches.CountAsync(AgentHost.Ct)));
        Assert.Empty(host.Factory.Graph.Requests);
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_COMPATIBLE_EMERGENCY_PROOF") is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
            var proof = new { schemaVersion = "sikkerheit-compatible-emergency-host-v1", managedEnabled = false,
                legacy012WholeConfigurationValid = true, wholeWin025BatchesAccepted = 2, exactByteHashStored = true,
                matchingReceipt = true, matchingDuplicateReceipt = true, currentPassPreserved = true,
                historicalFailSourcePolicy2Preserved = true, storedWin025Observations = facts.Count,
                old012HostCompatible = false, scope = "Disposable local PostgreSQL + current-source TestServer; exact deployed image/recovery still separate",
                hostDllSha256 = Hash(typeof(Sikkerheit.Host.Data.SikkerheitDb).Assembly.Location),
                contractsDllSha256 = Hash(typeof(Sikkerheit.Contracts.ContractSchemas).Assembly.Location) };
            await using var output = new FileStream(Path.Combine(directory, "compatible-emergency-host-proof.json"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await JsonSerializer.SerializeAsync(output, proof, new JsonSerializerOptions { WriteIndented = true }, AgentHost.Ct);
        }
    }

    private static Task<FakeAgent.Reply> LegacyCheckIn(FakeAgent agent) => agent.CheckInAsync(p =>
    {
        p["agentVersion"] = "0.3.12";
        p["supportedCheckIds"] = new JsonArray(Enumerable.Range(1, 24).Select(i => (JsonNode?)JsonValue.Create($"WIN-{i:000}")).ToArray());
        return p;
    });

    private static JsonObject Batch(FakeAgent agent, string scenario, DateTimeOffset? completed = null)
    {
        var batch = SyntheticWindowsData.Batch(agent, scenario, policyVersion: 2, completedAt: completed);
        batch["agentVersion"] = "0.3.13";
        batch["observations"] = new JsonArray(batch["observations"]!.AsArray()
            .Where(o => o!["checkId"]!.GetValue<string>() is "WIN-011" or "WIN-025").Select(o => o!.DeepClone()).ToArray());
        return batch;
    }

    private static void AssertReceipt(FakeAgent.Reply receipt, string id, long sequence, bool duplicate)
    {
        Assert.Equal(HttpStatusCode.OK, receipt.Status);
        Assert.Equal(id, receipt.Body.GetProperty("scanId").GetString());
        Assert.Equal(sequence, receipt.Body.GetProperty("sequence").GetInt64());
        Assert.Equal(duplicate, receipt.Body.GetProperty("duplicate").GetBoolean());
    }

    private static void AssertLegacyWholeConfiguration(JsonElement config)
    {
        using var source = Frozen(); var schema = JsonSchema.FromText(source.RootElement.GetProperty("configuration").GetRawText());
        Assert.True(schema.Evaluate(config, new EvaluationOptions { RequireFormatValidation = true }).IsValid);
    }

    private static void AssertFrozen012Rejects(byte[] bytes)
    {
        using var source = Frozen(); var obs = source.RootElement.GetProperty("observation");
        var id = new Uri(obs.GetProperty("$id").GetString()!); var registry = new SchemaRegistry();
        registry.Register(id, new JsonElementBaseDocument(obs, id));
        var schema = JsonSchema.FromText(source.RootElement.GetProperty("scanBatch").GetRawText(), new BuildOptions { SchemaRegistry = registry });
        using var batch = JsonDocument.Parse(bytes);
        Assert.False(schema.Evaluate(batch.RootElement, new EvaluationOptions { RequireFormatValidation = true }).IsValid);
    }

    private static JsonDocument Frozen()
    {
        using var stream = typeof(CompatibleEmergencyHostTests).Assembly.GetManifestResourceStream("LegacyAgent012Configuration.json")!;
        return JsonDocument.Parse(stream);
    }

    private static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
}
