using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Upgrade a populated 0031 schema on disposable PostgreSQL. No deployed service or endpoint is used.</summary>
public sealed class AgentHistoryUpgradeTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Upgrade_preserves_batches_and_reports_only_recent_timeouts_in_the_requested_organization()
    {
        var report = Environment.GetEnvironmentVariable("SIKKERHEIT_TIMEOUT_HISTORY_PROFILE");
        var profile = !string.IsNullOrWhiteSpace(report);
        int customers = profile ? 40 : 2, devices = profile ? 10 : 2, rounds = profile ? 84 : 6;
        string[] checks = profile ? AgentPlatforms.Checks("windows").ToArray() : ["WIN-024", "WIN-003"];
        var now = new DateTimeOffset(2026, 12, 13, 10, 0, 0, TimeSpan.Zero);
        var orgs = Enumerable.Range(0, customers).Select(_ => Guid.NewGuid()).ToArray();
        var (app, owner) = await postgres.CreateHistoricalAsync(31, Ct);
        await using var source = NpgsqlDataSource.Create(app);
        var scopes = new DbScopes(source);
        for (var i = 0; i < customers; i++)
            await SeedAsync(scopes, now, orgs[i], devices, rounds, checks, i % 2 == 0);

        var migrator = new SchemaMigrator(NullLogger<SchemaMigrator>.Instance);
        var watch = Stopwatch.StartNew();
        await migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct);
        var migrationMs = watch.Elapsed.TotalMilliseconds;
        await migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct);
        await using (var scope = await scopes.ReadAllAsync(Ct))
        {
            await using var command = new NpgsqlCommand("""
                select (select count(*) from scan_batch), (select count(*) from observation),
                       (select count(*) from scan_batch where agent_version is not null),
                       pg_relation_size('observation_agent_batch_check')
                """, scope.Connection, scope.Transaction);
            await using var reader = await command.ExecuteReaderAsync(Ct);
            Assert.True(await reader.ReadAsync(Ct));
            Assert.Equal(customers * devices * rounds, reader.GetInt64(0));
            Assert.Equal(customers * devices * rounds * checks.Length, reader.GetInt64(1));
            Assert.Equal(0, reader.GetInt64(2));
            Assert.True(reader.GetInt64(3) > 0);
        }

        await using var api = new ApiFactory(app);
        api.Clock.Set(now);
        var admin = await StaffClient.SignInAsync(api, "Admin");
        var times = new List<double>();
        var attempts = Math.Min(42, rounds);
        for (var i = 0; i < customers; i++)
        {
            watch.Restart();
            var response = await admin.GetAsync($"/api/v1/organizations/{orgs[i]}/devices?status=active&includeTimeoutHistory=true", "DevicePage");
            times.Add(watch.Elapsed.TotalMilliseconds);
            Assert.Equal(HttpStatusCode.OK, response.Status);
            var items = response.Body.GetProperty("items");
            Assert.Equal(devices, items.GetArrayLength());
            foreach (var device in items.EnumerateArray())
            {
                if (i % 2 != 0)
                {
                    Assert.False(device.TryGetProperty("timeoutHistory", out _));
                    continue;
                }
                var history = Assert.Single(device.GetProperty("timeoutHistory").EnumerateArray());
                Assert.Equal("WIN-024", history.GetProperty("checkId").GetString());
                Assert.Equal(attempts, history.GetProperty("attempts").GetInt32());
                Assert.Equal(attempts / 3, history.GetProperty("timeouts").GetInt32());
                Assert.Equal(attempts - attempts / 3, history.GetProperty("collected").GetInt32());
                Assert.Equal("timeout", history.GetProperty("latest").GetString());
                Assert.Equal(JsonValueKind.Null, history.GetProperty("lastCollectedVersion").ValueKind);
                Assert.Equal(JsonValueKind.Null, history.GetProperty("lastTimeoutVersion").ValueKind);
            }
        }
        if (!profile) return;
        await using var file = new FileStream(report!, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await JsonSerializer.SerializeAsync(file, new
        {
            customers, devicesPerCustomer = devices, rounds, checksPerScan = checks.Length,
            observations = customers * devices * rounds * checks.Length, migrationMs,
            firstListMs = times[0], sequentialListTotalMs = times.Sum(),
            p95ListMs = times.Order().ElementAt((int)Math.Ceiling(times.Count * 0.95) - 1)
        }, cancellationToken: Ct);
    }

    private static async Task SeedAsync(DbScopes scopes, DateTimeOffset now, Guid org, int devices, int rounds,
        string[] checks, bool affected)
    {
        await using var scope = await scopes.OrganizationAsync(org, Ct);
        // Older scans of the same check must not inflate the seven-day total. Only alternate tenants had timeouts.
        await using var command = new NpgsqlCommand("""
            insert into organization (id,name,timezone,report_language,status,created_at)
                values (@org,'Synthetic','Europe/Oslo','en','active',@now-interval '30 days');
            insert into device (organization_id,id,display_name,installation_id,machine_fingerprint_hash,public_key_jwk,
                                key_thumbprint,key_protection,enrolled_at,last_seen_at,agent_version)
                select @org,gen_random_uuid(),'PC-'||n,gen_random_uuid(),'demo-'||n,'{}','demo-'||n,'software',
                       @now-interval '30 days',@now,'0.3.15' from generate_series(1,@devices) n;
            insert into subject (organization_id,id,type,key,device_id,first_seen_at,last_seen_at)
                select @org,id,'device',id::text,id,enrolled_at,@now from device where organization_id=@org;
            insert into scan_batch (organization_id,device_id,id,scan_id,sequence,policy_version,started_at,completed_at,
                                    sent_at,received_at,payload_hash,clock_inconsistent,is_full,replaced_projection)
                select @org,d.id,gen_random_uuid(),gen_random_uuid(),n,1,ts-interval '1 minute',ts,ts,ts,'demo',false,true,true
                from device d cross join generate_series(1,@rounds) n
                cross join lateral (select @now-interval '15 minutes'-(@rounds-n)*interval '4 hours' as ts) t
                where d.organization_id=@org;
            insert into observation (organization_id,id,subject_id,check_id,source,scan_batch_id,observed_at,received_at,
                                     collection_status,reason_code,evidence)
                select @org,gen_random_uuid(),device_id,c,'agent',b.id,completed_at,received_at,
                       case when timeout then 'unavailable' else 'collected' end,
                       case when timeout then 'collector_timeout' end,
                       case when not timeout then '{}'::jsonb end
                from scan_batch b cross join unnest(@checks) c
                cross join lateral (select @affected and c='WIN-024' and b.sequence%3=0 as timeout) t
                where b.organization_id=@org
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org);
        command.Parameters.AddWithValue("now", now);
        command.Parameters.AddWithValue("devices", devices);
        command.Parameters.AddWithValue("rounds", rounds);
        command.Parameters.AddWithValue("checks", checks);
        command.Parameters.AddWithValue("affected", affected);
        await command.ExecuteNonQueryAsync(Ct);
        await scope.CommitAsync(Ct);
    }
}
