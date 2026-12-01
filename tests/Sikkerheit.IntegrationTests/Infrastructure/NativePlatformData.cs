using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Opt-in replay of privately saved native facts; test identities never leave the disposable backend.</summary>
public static class NativePlatformData
{
    public static bool Enabled => Environment.GetEnvironmentVariable("SIKKERHEIT_PLATFORM_SIX_ROOT") is not null;
    public static string Root => Environment.GetEnvironmentVariable("SIKKERHEIT_PLATFORM_SIX_ROOT")!;
    public static JsonObject Load(string platform, string snapshot)
    {
        var envelope = JsonNode.Parse(File.ReadAllText(Path.Combine(Root, platform + "-" + snapshot + ".json")))!;
        Assert.Equal(platform, envelope["platform"]!.GetValue<string>());
        Assert.Empty(envelope["replacements"]!.AsArray());
        return envelope["batch"]!.DeepClone().AsObject();
    }
    public static JsonObject Batch(FakeAgent agent, string platform, string snapshot, long sequence)
    {
        var batch = Load(platform, snapshot);
        batch["scanId"] = Guid.NewGuid().ToString();
        batch["machineFingerprint"] = agent.Fingerprint;
        batch["sequence"] = sequence;
        batch["policyVersion"] = 2;
        return batch;
    }
    public static DateTimeOffset Completed(string platform, string snapshot) =>
        DateTimeOffset.Parse(Load(platform, snapshot)["completedAt"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
    // A saved legacy native envelope must not acquire synthetic facts for newly introduced collectors.
    public static string[] CheckIds(string platform) => Load(platform, "native")["observations"]!.AsArray()
        .Select(o => o!["checkId"]!.GetValue<string>()).Where(id => AgentPlatforms.Checks(platform).Contains(id)).Distinct().ToArray();
    public static async Task<AgentHost> HostAsync(PostgresFixture postgres, string platform)
    {
        var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false";
            f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false";
            f.Settings["AteraTickets:Enabled"] = "false";
        });
        var revision = await host.NewPolicyAsync(p =>
        {
            // Organization policies retain mandatory WIN-011; check-in filters it out for macOS devices.
            p["activeCheckIds"] = new JsonArray(CheckIds(platform).Append("WIN-011").Distinct()
                .Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
            foreach (var id in CheckIds(platform)) p["checks"]![id]!["assessmentMode"] = "informational";
        });
        Assert.True(revision.Status == HttpStatusCode.Created, revision.Body.GetRawText());
        await host.MoveToAsync(Completed(platform, "latest").AddMinutes(5));
        return host;
    }
    public static async Task<Dictionary<Guid, string>> HashesAsync(AgentHost host)
    {
        await using var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct);
        await using var command = new NpgsqlCommand("select id,md5(row_to_json(o)::text) from observation o where source='agent'", scope.Connection, scope.Transaction);
        await using var reader = await command.ExecuteReaderAsync(AgentHost.Ct);
        var result = new Dictionary<Guid, string>();
        while (await reader.ReadAsync(AgentHost.Ct)) result.Add(reader.GetGuid(0), reader.GetString(1));
        return result;
    }
    public static void NoSecrets(AgentHost host, FakeAgent agent, params string[] text)
    {
        var sources = text.Concat(host.Factory.Logs.Entries.Select(e => e.Message));
        var secrets = new[] { host.KeySecret, agent.EnrollmentKey, agent.Token, host.Admin.Csrf }
            .Where(s => !string.IsNullOrEmpty(s)).ToArray();
        Assert.True(!sources.Any(s => secrets.Any(k => s.Contains(k!, StringComparison.Ordinal))), "A synthetic credential appeared in a laboratory log/error/report");
    }
    public static void Receipt(string name, object value) =>
        File.WriteAllText(Path.Combine(Root, name + ".json"), JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }));
}
