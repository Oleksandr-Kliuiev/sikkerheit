using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Opt-in full intake/evaluation workload on disposable PostgreSQL. Never targets a deployed service.</summary>
public sealed partial class WindowsFleetCapacityTests(PostgresFixture postgres)
{
    public static bool Enabled => Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_FLEET_PROFILE") == "1";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit isolated Windows fleet capacity profile only")]
    public async Task Forty_organizations_and_400_devices_preserve_history_under_parallel_intake_and_repeats()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        factory.Settings["Jobs:Enabled"] = "false";
        factory.Settings["Jobs:SchedulerEnabled"] = "false";
        factory.Settings["Assurance:Enabled"] = "false";
        factory.Settings["AteraTickets:Enabled"] = "false";
        var networkEnabled = Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_FLEET_NETWORK") == "1";
        await using var external = FleetExternalCapacity.Configure(factory, networkEnabled);
        await using var proxy = networkEnabled ? await LoopbackHttpsProxy.StartAsync(factory, Ct) : null;
        factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 14, 10);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var scopes = factory.Services.GetRequiredService<DbScopes>();
        var fleet = new List<(Guid Org, FakeAgent Agent)>();
        var groups = new List<Guid>();
        try
        {
            for (var organization = 0; organization < 40; organization++)
            {
                var created = await admin.PostAsync("/api/v1/organizations", new
                {
                    name = "SYNTHETIC FLEET " + organization, timezone = "Europe/Oslo", reportLanguage = "en",
                }, "Organization");
                Assert.Equal(HttpStatusCode.Created, created.Status);
                var org = created.Body.GetProperty("id").GetGuid();
                groups.Add(org);
                var prefix = $"/api/v1/organizations/{org}";
                var revisions = await admin.GetAsync(prefix + "/policy-revisions", "PolicyRevisionPage");
                var revision = revisions.Body.GetProperty("items")[0];
                var configuration = JsonNode.Parse(revision.GetProperty("configuration").GetRawText())!.AsObject();
                SyntheticWindowsData.Configure(configuration, assessed: true);
                TestPolicy.WithReasons(configuration);
                var saved = await admin.PostAsync(prefix + "/policy-revisions", new { configuration }, "PolicyRevision",
                    ifMatch: "\"" + revision.GetProperty("version").GetInt32() + "\"");
                Assert.Equal(HttpStatusCode.Created, saved.Status);
                var key = await admin.PostAsync(prefix + "/enrollment-keys", new { label = "Synthetic fleet" }, "EnrollmentKey");
                var secret = key.Body.GetProperty("enrollmentKey").GetString()!;
                for (var device = 0; device < 10; device++)
                {
                    var agent = new FakeAgent(factory, secret, displayName: $"LAB-{organization:00}-{device:00}",
                        smbiosUuid: Guid.NewGuid().ToString(), machineGuid: Guid.NewGuid().ToString());
                    fleet.Add((org, agent));
                    await agent.EnrollOkAsync();
                    await agent.StartSessionAsync();
                    Assert.Equal(HttpStatusCode.OK, (await agent.CheckInAsync()).Status);
                }
                // Only onboarding is staggered with the fixture clock: keep the real 60/IP/minute limiter intact.
                // Session lifetime is 60 minutes, so the oldest token remains valid through the measured workload.
                factory.Clock.Set(factory.Clock.GetUtcNow().AddSeconds(61));
            }

            string[] scenarios = ["healthy", "risky", "unknown", "collector_errors"];
            var batches = fleet.Select((x, i) => SyntheticWindowsData.Batch(x.Agent, scenarios[i % scenarios.Length])).ToArray();
            var first = await WaveAsync(fleet, batches, duplicate: false);
            var beforeRepeat = await InventoryAsync(scopes);
            Assert.Equal(400, beforeRepeat.Batches);
            Assert.Equal(400 * AgentPlatforms.Checks("windows").Count(), beforeRepeat.AgentObservations);
            var oldIds = await ObservationHashesAsync(scopes);
            var repeated = await WaveAsync(fleet, batches, duplicate: true);
            Assert.Equal(beforeRepeat, await InventoryAsync(scopes));
            var next = fleet.Select(x => SyntheticWindowsData.Batch(x.Agent, "recovered")).ToArray();
            var second = await WaveAsync(fleet, next, duplicate: false);
            var backlog = new List<object>();
            if (networkEnabled)
            {
                factory.Clock.Set(new DateTimeOffset(2026, 10, 19, 8, 0, 0, TimeSpan.Zero));
                foreach (var group in fleet.Chunk(10))
                {
                    foreach (var item in group) await item.Agent.StartSessionAsync();
                    factory.Clock.Set(factory.Clock.GetUtcNow().AddSeconds(61));
                }
                admin = await StaffClient.SignInAsync(factory, "Admin");
                if (external is not null) await external.PrepareAsync(admin, groups, Ct);
                var externalWork = external?.DrainAsync(Ct) ?? Task.CompletedTask;
                var reports = NetworkReportsAsync(factory, admin, groups);
                for (var wave = 0; wave < 3; wave++)
                {
                    var saved = fleet.Select(x => SyntheticWindowsData.Batch(x.Agent, "recovered")).ToArray();
                    backlog.Add(await WaveAsync(fleet, saved, duplicate: false));
                }
                await reports;
                await externalWork;
            }
            var final = await InventoryAsync(scopes);
            Assert.Equal(400, final.Devices);
            Assert.Equal(networkEnabled ? 2000 : 800, final.Batches);
            Assert.Equal((networkEnabled ? 2000 : 800) * AgentPlatforms.Checks("windows").Count(), final.AgentObservations);
            Assert.Equal(0, final.DuplicateBatches);
            Assert.Equal(0, final.DuplicateObservations);
            Assert.Equal(0, final.DuplicateAssessments);
            var newIds = await ObservationHashesAsync(scopes);
            Assert.All(oldIds, row => Assert.Equal(row.Value, newIds[row.Key]));
            foreach (var org in groups)
            {
                await using var scope = await scopes.OrganizationAsync(org, Ct);
                await using var command = new NpgsqlCommand("""
                    select (select count(*) from device),
                           (select count(*) from scan_batch),
                           (select count(*) from observation where source='agent'),
                           (select count(*) from device where organization_id<>@org)
                    """, scope.Connection, scope.Transaction);
                command.Parameters.AddWithValue("org", org);
                await using var reader = await command.ExecuteReaderAsync(Ct);
                Assert.True(await reader.ReadAsync(Ct));
                Assert.Equal(10, reader.GetInt64(0));
                Assert.Equal(networkEnabled ? 50 : 20, reader.GetInt64(1));
                Assert.Equal((networkEnabled ? 50 : 20) * AgentPlatforms.Checks("windows").Count(), reader.GetInt64(2));
                Assert.Equal(0, reader.GetInt64(3));
            }
            var report = new
            {
                status = "passed", profile = networkEnabled ? "loopback_https_proxy_windows_fleet" : "in_process_http_real_postgres_agent_intake",
                organizations = 40, devices = 400, concurrency = 8,
                firstWaveScenarios = scenarios.ToDictionary(s => s, _ => 100), secondWaveScenario = "recovered",
                checksPerBatch = AgentPlatforms.Checks("windows").Count(),
                uniqueBatches = final.Batches, agentObservations = final.AgentObservations,
                firstWave = first, repeatWave = repeated, secondWave = second, backlogWaves = backlog,
                previousObservationRowsPreserved = oldIds.Count, allOrganizationScopesIsolated = true,
                duplicateBatches = 0, duplicateObservations = 0, duplicateAssessments = 0,
                externalCapacity = external is null ? null : await external.ResultAsync(Ct),
                onboarding = "Outside measured waves; fixture clock staggered to preserve anonymous rate limits",
                limits = new[] { "Synthetic Windows evidence", networkEnabled ? "Loopback TCP/TLS reverse proxy, not deployed Caddy" : "ASP.NET TestServer, not network throughput",
                    "Local Mac/PostgreSQL, not VPS capacity", "No real M365, Atera or customer endpoints" },
            };
            var path = Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_FLEET_REPORT");
            if (path is not null)
            {
                await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                await JsonSerializer.SerializeAsync(file, report, cancellationToken: Ct);
            }
        }
        finally
        {
            foreach (var item in fleet) item.Agent.Dispose();
        }
    }

    private static async Task NetworkReportsAsync(ApiFactory factory, StaffClient admin, List<Guid> organizations)
    {
        var period = Sikkerheit.Host.Reports.ReportPeriod.Week(TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo"), 2026, 42);
        var ids = new List<(Guid Org, Guid Id)>();
        foreach (var organization in organizations.Take(4))
        {
            var answer = await admin.PostAsync($"/api/v1/organizations/{organization}/reports", new
            { periodStart = FakeAgent.Time(period.Start), periodEnd = FakeAgent.Time(period.End), format = "html", kind = "weekly" }, "Report");
            Assert.Equal(HttpStatusCode.Accepted, answer.Status);
            ids.Add((organization, answer.Body.GetProperty("id").GetGuid()));
        }
        var runner = factory.Services.GetRequiredService<Sikkerheit.Host.Jobs.JobRunner>();
        while (await runner.RunOnceAsync(Ct)) { }
        foreach (var (organization, id) in ids)
            Assert.Equal(HttpStatusCode.OK, (await admin.DownloadAsync($"/api/v1/organizations/{organization}/reports/{id}/download")).Status);
    }

    private static async Task<object> WaveAsync(List<(Guid Org, FakeAgent Agent)> fleet, JsonObject[] batches, bool duplicate)
    {
        var durations = new ConcurrentBag<double>();
        var started = Stopwatch.GetTimestamp();
        await Parallel.ForEachAsync(Enumerable.Range(0, fleet.Count), new ParallelOptions
        {
            MaxDegreeOfParallelism = 8, CancellationToken = Ct,
        }, async (index, _) =>
        {
            var at = Stopwatch.GetTimestamp();
            var answer = await fleet[index].Agent.SubmitAsync(batches[index]);
            Assert.Equal(HttpStatusCode.OK, answer.Status);
            Assert.Equal(duplicate, answer.Body.GetProperty("duplicate").GetBoolean());
            durations.Add(Stopwatch.GetElapsedTime(at).TotalMilliseconds);
        });
        var seconds = Stopwatch.GetElapsedTime(started).TotalSeconds;
        var sorted = durations.Order().ToArray();
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_FLEET_NETWORK") == "1")
        {
            Assert.InRange(sorted[(int)Math.Ceiling(sorted.Length * .95) - 1], 0, 5000);
            Assert.InRange(sorted[^1], 0, 15000);
        }
        return new { requests = fleet.Count, seconds, requestsPerSecond = fleet.Count / seconds,
            p50Milliseconds = sorted[(int)Math.Ceiling(sorted.Length * .50) - 1],
            p95Milliseconds = sorted[(int)Math.Ceiling(sorted.Length * .95) - 1],
            maximumMilliseconds = sorted[^1], errors = 0 };
    }

    private sealed record Inventory(long Devices, long Batches, long AgentObservations, long Assessments,
        long DuplicateBatches, long DuplicateObservations, long DuplicateAssessments);

    private static async Task<Inventory> InventoryAsync(DbScopes scopes)
    {
        await using var scope = await scopes.ReadAllAsync(Ct);
        await using var command = new NpgsqlCommand("""
            select (select count(*) from device), (select count(*) from scan_batch),
              (select count(*) from observation where source='agent'), (select count(*) from assessment),
              (select count(*) from (select 1 from scan_batch group by organization_id,device_id,sequence having count(*)>1)t),
              (select count(*) from (select 1 from observation where source='agent' group by organization_id,scan_batch_id,subject_id,check_id having count(*)>1)t),
              (select count(*) from (select 1 from assessment where observation_id is not null group by organization_id,observation_id,evaluated_policy_version,rule_version,assessment_scope having count(*)>1)t)
            """, scope.Connection, scope.Transaction);
        await using var reader = await command.ExecuteReaderAsync(Ct);
        Assert.True(await reader.ReadAsync(Ct));
        return new(reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3),
            reader.GetInt64(4), reader.GetInt64(5), reader.GetInt64(6));
    }

    private static async Task<Dictionary<Guid, string>> ObservationHashesAsync(DbScopes scopes)
    {
        await using var scope = await scopes.ReadAllAsync(Ct);
        await using var command = new NpgsqlCommand("select id,md5(row_to_json(o)::text) from observation o", scope.Connection, scope.Transaction);
        await using var reader = await command.ExecuteReaderAsync(Ct);
        var result = new Dictionary<Guid, string>();
        while (await reader.ReadAsync(Ct)) result.Add(reader.GetGuid(0), reader.GetString(1));
        return result;
    }
}
