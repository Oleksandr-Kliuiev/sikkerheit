using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>
/// The jobs behind the overview across customers: the summary a report gets with ready (report_generate) and the progress
/// of a collection run (m365_collect), with the database rules that keep both.
/// </summary>
[Enforcement("worker")]
public sealed class PortalOverviewWorkerTests(PostgresFixture postgres) : IAsyncLifetime
{
    private static readonly string[] CoreModules =
        ["tenant", "users", "licenses", "roles", "auth_methods", "security_defaults", "conditional_access", "authorization_policy",
         "per_user_mfa"];

    private ContractHost _host = null!;

    public async ValueTask InitializeAsync()
    {
        _host = await ContractHost.StartAsync(postgres);
        await _host.MoveToAsync(2026, 10, 14, 9);
    }

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private static CancellationToken Ct => ContractHost.Ct;

    private static DateTimeOffset Utc(string value) => DateTimeOffset.Parse(value, CultureInfo.InvariantCulture);

    private string Owner => new NpgsqlConnectionStringBuilder(_host.Factory.ConnectionString)
    {
        Username = "sikkerheit_owner", Password = "owner-test",
    }.ConnectionString;

    private async Task<(Guid Org, FakeTenant Tenant)> ConnectedAsync()
    {
        var tenant = _host.Tenant();
        tenant.SecurityDefaults = true;
        tenant.AddUser("alice", methods: "fido2");
        var org = await _host.OrganizationAsync();
        await _host.ConnectAsync(org, tenant);
        await _host.RunJobsAsync();
        return (org, tenant);
    }

    private async Task<Guid> RequestCollectionAsync(Guid org)
    {
        var requested = await _host.Admin.PostAsync($"/api/v1/organizations/{org}/collection-runs",
            new { idempotencyKey = Guid.NewGuid() }, "CollectionRun");
        Assert.Equal(HttpStatusCode.Accepted, requested.Status);
        return Guid.Parse(requested.Body.GetProperty("id").GetString()!);
    }

    /// <summary>The run as listCollectionRuns answers it, validated against CollectionRun.</summary>
    private async Task<JsonElement> RunViewAsync(Guid org, Guid runId)
    {
        var page = await _host.Admin.GetAsync($"/api/v1/organizations/{org}/collection-runs", "CollectionRunPage");
        return page.Body.GetProperty("items").EnumerateArray().Single(r => r.GetProperty("id").GetString() == runId.ToString()).Clone();
    }

    private static string[] Modules(JsonElement capabilities) =>
        capabilities.EnumerateArray().Select(c => c.GetProperty("module").GetString()!).ToArray();

    private async Task<string> ConnectionCapabilitiesAsync(Guid org) =>
        (await _host.Admin.GetAsync($"/api/v1/organizations/{org}/m365-connection", "TenantConnection"))
        .Body.GetProperty("capabilities").GetRawText();

    private async Task EventAsync(Guid org, string eventType, string cause, DateTimeOffset at, string severity = "warning")
    {
        var finding = await _host.InsertFindingAsync(org, severity: severity, openedAt: at.AddDays(-30));
        await using var scope = await _host.Scopes.OrganizationAsync(org, Ct);
        scope.Db.FindingEvents.Add(new FindingEvent
        {
            OrganizationId = org, FindingId = finding, Id = Guid.CreateVersion7(), EventType = eventType, Cause = cause,
            OccurredAt = at,
        });
        await scope.CommitAsync(Ct);
    }

    [Fact]
    [Invariant("INV-254")]
    public async Task Inv254_a_report_becomes_ready_only_with_the_summary_of_its_html_and_keeps_it()
    {
        var org = await _host.OrganizationAsync();
        // Every state of a report row as the database stores it (a trigger of the test, as the owner).
        await using (var connection = new NpgsqlConnection(Owner))
        {
            await connection.OpenAsync(Ct);
            await using var log = new NpgsqlCommand("""
                create table public.report_log (seq bigserial primary key, report_id uuid, state text, summary jsonb);
                create function public.log_report() returns trigger language plpgsql security definer as $$
                begin
                    insert into public.report_log (report_id, state, summary) values (new.id, new.state, new.summary);
                    return null;
                end $$;
                create trigger log_report after insert or update on report for each row execute function public.log_report();
                """, connection);
            await log.ExecuteNonQueryAsync(Ct);
        }
        // Tuesday of 2026-W42 in Oslo: one new critical issue, one return, one fix and one applicability change.
        var at = Utc("2026-10-13T08:00:00Z");
        await EventAsync(org, "opened", "source_change", at, "critical");
        await EventAsync(org, "reopened", "source_change", at);
        await EventAsync(org, "resolved", "source_change", at);
        await EventAsync(org, "resolved", "applicability_change", at);
        await _host.MoveToAsync(2026, 10, 20, 9);
        var created = await _host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" }, "Report");
        Assert.Equal(JsonValueKind.Null, created.Body.GetProperty("summary").ValueKind);
        await _host.RunJobsAsync();

        var page = await _host.Admin.GetAsync($"/api/v1/organizations/{org}/reports", "ReportPage");
        var report = Assert.Single(page.Body.GetProperty("items").EnumerateArray());
        Assert.Equal("ready", report.GetProperty("state").GetString());
        var summary = report.GetProperty("summary");
        var period = summary.GetProperty("period");
        Assert.Equal(1, period.GetProperty("newFindings").GetInt32());
        Assert.Equal(1, period.GetProperty("returnedFindings").GetInt32());
        Assert.Equal(1, period.GetProperty("confirmedFixes").GetInt32());
        Assert.Equal(1, period.GetProperty("otherClosures").GetInt32());
        Assert.Equal((1, 1, 1), (summary.GetProperty("openCritical").GetInt32(), summary.GetProperty("opened").GetInt32(),
            summary.GetProperty("verified").GetInt32()));
        var reportId = Guid.Parse(report.GetProperty("id").GetString()!);
        Report row;
        await using (var scope = await _host.Scopes.OrganizationAsync(org, Ct))
        {
            row = await scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, Ct);
        }
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
        Assert.Equal(ReportSummary.From(snapshot), JsonSerializer.Deserialize<ReportSummary>(row.Summary!, ApiJson.Options));
        var html = (await _host.Admin.DownloadAsync($"/api/v1/organizations/{org}/reports/{reportId}/download")).Text;
        // Snapshot v21 keeps new and returning issues separate in both the summary and the document.
        Assert.Contains("<b>1</b><span><strong>nye avvik</strong>", html, StringComparison.Ordinal);
        Assert.Contains("Antall ulike avvik som kom tilbake i perioden er 1.", html, StringComparison.Ordinal);
        Assert.Contains("<b>1</b><span><strong>lukket etter ny kontroll</strong>", html, StringComparison.Ordinal);

        // A second week: the generation never stores a ready row without its summary (the rule is the service's until a
        // later contract migration, so the previous service can still run on this schema after a rollback).
        Assert.Equal(HttpStatusCode.Accepted, (await _host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { periodStart = "2026-10-04T22:00:00Z", periodEnd = "2026-10-11T22:00:00Z", format = "html", kind = "weekly" }, "Report")).Status);
        await _host.RunJobsAsync();
        var states = new List<(Guid Report, string State, bool Summary)>();
        await using (var connection = new NpgsqlConnection(Owner))
        {
            await connection.OpenAsync(Ct);
            await using var read = new NpgsqlCommand("select report_id, state, summary is not null from public.report_log order by seq", connection);
            await using var reader = await read.ExecuteReaderAsync(Ct);
            while (await reader.ReadAsync(Ct)) states.Add((reader.GetGuid(0), reader.GetString(1), reader.GetBoolean(2)));
        }
        Assert.Equal(2, states.Count(entry => entry.State == "ready"));
        Assert.All(states, entry => Assert.Equal(entry.State == "ready", entry.Summary));
        // A ready report keeps its summary: the immutability trigger refuses any rewrite.
        await using (var scope = await _host.Scopes.OrganizationAsync(org, Ct))
        {
            var refused = await Assert.ThrowsAsync<PostgresException>(() => scope.Db.Database.ExecuteSqlInterpolatedAsync(
                $"update report set summary = '{{\"opened\": 0}}'::jsonb where id = {reportId}", Ct));
            Assert.Equal("P0001", refused.SqlState);
        }
        await using (var scope = await _host.Scopes.OrganizationAsync(org, Ct))
        {
            Assert.Equal(row.Summary, (await scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, Ct)).Summary);
        }
    }

    [Fact]
    [Invariant("INV-255")]
    public async Task Inv255_progress_exists_only_while_the_run_is_running_whatever_ends_it()
    {
        var (org, _) = await ConnectedAsync();
        var first = await _host.LastRunAsync(org);
        Assert.Contains(first.State, new[] { "completed", "partial" });
        Assert.Null(first.Progress);

        // A run cancelled in the middle: the disconnect closes it and the database clears its progress.
        var runId = Guid.Empty;
        JsonElement? during = null;
        _host.Graph.OnRequest = async path =>
        {
            if (during is null && path == "/users")
            {
                during = await RunViewAsync(org, runId);
                await _host.Admin.PostAsync($"/api/v1/organizations/{org}/m365-connection/disconnect", new { }, "TenantConnection");
            }
        };
        runId = await RequestCollectionAsync(org);
        await _host.RunJobsAsync();
        _host.Graph.OnRequest = null;
        Assert.NotNull(during);
        Assert.Equal(("running", "collecting", "users"), (during.Value.GetProperty("state").GetString(),
            during.Value.GetProperty("progress").GetProperty("phase").GetString(),
            during.Value.GetProperty("progress").GetProperty("module").GetString()));
        var cancelled = await _host.RunAsync(org, runId);
        Assert.Equal(("failed", "cancelled", null), (cancelled.State, cancelled.FailureCode, cancelled.Progress));
        // Only what was finished before the cancellation; the later writes of the job did not reach the closed run.
        Assert.Equal(["tenant"], Modules(JsonDocument.Parse(cancelled.Capabilities).RootElement));
        Assert.Equal(JsonValueKind.Null, (await RunViewAsync(org, runId)).GetProperty("progress").ValueKind);

        // In the database: a run that is not running keeps no progress, however it is written.
        await using (var scope = await _host.Scopes.OrganizationAsync(org, Ct))
        {
            var refused = await Assert.ThrowsAsync<PostgresException>(() => scope.Db.Database.ExecuteSqlInterpolatedAsync($$"""
                insert into collection_run (organization_id, id, trigger, state, queued_at, progress)
                values ({{org}}, {{Guid.NewGuid()}}, 'manual', 'queued', now(), '{"phase": "collecting"}'::jsonb)
                """, Ct));
            Assert.Equal((PostgresErrorCodes.CheckViolation, "collection_run_progress"), (refused.SqlState, refused.ConstraintName));
        }
        var abandoned = Guid.NewGuid();
        await using (var scope = await _host.Scopes.OrganizationAsync(org, Ct))
        {
            await scope.Db.Database.ExecuteSqlInterpolatedAsync($$"""
                insert into collection_run (organization_id, id, trigger, state, queued_at, started_at, progress)
                values ({{org}}, {{abandoned}}, 'scheduled', 'running', now(), now(), '{"phase": "collecting", "module": "roles"}'::jsonb)
                """, Ct);
            await scope.Db.Database.ExecuteSqlInterpolatedAsync(
                $"update collection_run set state = 'failed', failure_code = 'run_timeout', completed_at = now() where id = {abandoned}", Ct);
            await scope.Db.Database.ExecuteSqlInterpolatedAsync(
                $"update collection_run set progress = '{{\"phase\": \"assessing\"}}'::jsonb where id = {runId}", Ct);
            await scope.CommitAsync(Ct);
        }
        Assert.Null((await _host.RunAsync(org, abandoned)).Progress);
        Assert.Null((await _host.RunAsync(org, runId)).Progress);
    }

    [Fact]
    [Invariant("INV-256")]
    public async Task Inv256_progress_is_written_only_under_the_lease_and_grows_within_an_attempt()
    {
        var (org, _) = await ConnectedAsync();
        // Every write of a run as the database sees it, in order (a trigger of the test, as the owner).
        await using (var connection = new NpgsqlConnection(Owner))
        {
            await connection.OpenAsync(Ct);
            await using var log = new NpgsqlCommand("""
                create table public.progress_log (seq bigserial primary key, run_id uuid, state text, progress jsonb,
                                                  capabilities jsonb);
                create function public.log_progress() returns trigger language plpgsql security definer as $$
                begin
                    insert into public.progress_log (run_id, state, progress, capabilities)
                    values (new.id, new.state, new.progress, new.capabilities);
                    return null;
                end $$;
                create trigger log_progress after update on collection_run for each row execute function public.log_progress();
                """, connection);
            await log.ExecuteNonQueryAsync(Ct);
        }
        var run = await _host.CollectAsync(org);
        Assert.Contains(run.State, new[] { "completed", "partial" });
        Assert.Null(run.Progress);

        var writes = new List<(string State, JsonElement? Progress, string[] Modules)>();
        await using (var connection = new NpgsqlConnection(Owner))
        {
            await connection.OpenAsync(Ct);
            await using var read = new NpgsqlCommand(
                "select state, progress::text, capabilities::text from public.progress_log where run_id = @run order by seq", connection);
            read.Parameters.AddWithValue("run", run.Id);
            await using var reader = await read.ExecuteReaderAsync(Ct);
            while (await reader.ReadAsync(Ct))
            {
                writes.Add((reader.GetString(0), reader.IsDBNull(1) ? null : JsonDocument.Parse(reader.GetString(1)).RootElement.Clone(),
                    Modules(JsonDocument.Parse(reader.GetString(2)).RootElement)));
            }
        }
        var running = writes.Where(w => w.State == "running" && w.Progress is not null).ToList();
        var order = running.Where(w => w.Progress!.Value.GetProperty("phase").GetString() == "collecting")
            .Select(w => w.Progress!.Value.GetProperty("module").GetString()!).ToList();
        // The core modules in the order they are read, then the licensed extensions that are switched on.
        Assert.Equal(CoreModules, order.Take(CoreModules.Length));
        Assert.All(order.Skip(CoreModules.Length), m => Assert.Contains(m, Host.M365.CloudExtensionCollector.Checks.Values));
        Assert.Equal("assessing", running[^1].Progress!.Value.GetProperty("phase").GetString());
        for (var i = 1; i < running.Count; i++)
        {
            Assert.Superset(running[i - 1].Modules.ToHashSet(), running[i].Modules.ToHashSet());
            Assert.Equal(running[i].Modules.Length, running[i].Modules.Distinct().Count());
        }
        Assert.Equal(Sikkerheit.Contracts.Catalog.GraphModules, running[^1].Modules);
        Assert.Equal((run.State, (JsonElement?)null), (writes[^1].State, writes[^1].Progress));

        // Lost lease: another worker takes the job over while licenses are read; the old owner writes nothing more.
        var connectionBefore = await ConnectionCapabilitiesAsync(org);
        var taken = false;
        _host.Graph.OnRequest = async path =>
        {
            if (!taken && path == "/subscribedSkus")
            {
                taken = true;
                await using var platform = await _host.Scopes.PlatformAsync(Ct);
                await platform.Db.Database.ExecuteSqlRawAsync(
                    "update job set lease_token = lease_token + 1 where type = 'm365_collect' and state = 'running'", Ct);
                await platform.CommitAsync(Ct);
            }
        };
        var lostId = await RequestCollectionAsync(org);
        await _host.RunJobsAsync();
        _host.Graph.OnRequest = null;
        Assert.True(taken);
        var lost = await RunViewAsync(org, lostId);
        Assert.Equal(("running", "licenses"), (lost.GetProperty("state").GetString(),
            lost.GetProperty("progress").GetProperty("module").GetString()));
        Assert.Equal(["tenant", "users"], Modules(lost.GetProperty("capabilities")));
        Assert.Empty(await _host.ObservationsAsync(org, lostId));
        Assert.Equal(connectionBefore, await ConnectionCapabilitiesAsync(org));
    }
}
