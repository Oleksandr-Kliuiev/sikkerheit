using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;
using static Sikkerheit.NativeHostQualification.NativeApi;

namespace Sikkerheit.NativeHostQualification;

internal sealed partial class NativeDriver(ProbeConfig config, string output, NativeFactory factory,
    NativeNetwork network, X509Certificate2 certificate, NativeApi api) : IAsyncDisposable
{
    private readonly List<object> cases = [];
    private DbScopes Scopes => factory.Services.GetRequiredService<DbScopes>();
    private JobRunner Runner => factory.Services.GetRequiredService<JobRunner>();

    public static async Task<NativeDriver> StartAsync(ProbeConfig config, string output, CancellationToken ct)
    {
        // WAF content-root lookup must not require a source checkout on the VPS.
        Environment.SetEnvironmentVariable("ASPNETCORE_TEST_CONTENTROOT_SIKKERHEIT_HOST", AppContext.BaseDirectory);
        var network = new NativeNetwork(); var factory = new NativeFactory(config, network); var cert = NativeFactory.Certificate();
        factory.Listen(cert); var api = new NativeApi(factory.Client(cert));
        await api.LoginAsync("Admin", ct);
        Require(factory.Services.GetRequiredService<IExternalDnsSessionFactory>() is ExternalDnsSessionFactory, "real_session_factory_required");
        Require(factory.Services.GetRequiredService<TimeProvider>() == TimeProvider.System, "real_clock_required");
        await using (var db = await factory.Services.GetRequiredService<DbScopes>().PlatformAsync(ct))
        {
            await using var role = new NpgsqlCommand("select current_user='sikkerheit_app' and not rolsuper and not rolbypassrls from pg_roles where rolname=current_user", db.Connection, db.Transaction);
            Require(await role.ExecuteScalarAsync(ct) is true, "nonprivileged_app_role_required");
            await using var rls = new NpgsqlCommand("select count(*)=7 and bool_and(relrowsecurity and relforcerowsecurity) from pg_class where relname in ('external_asset','external_profile','external_scope','external_run','external_execution','external_budget','external_schedule')", db.Connection, db.Transaction);
            Require(await rls.ExecuteScalarAsync(ct) is true, "seven_forced_rls_tables_required");
        }
        return new(config, output, factory, network, cert, api);
    }

    private async Task SaveAsync(string name, object value, CancellationToken ct) =>
        await File.WriteAllTextAsync(Path.Combine(output, name), JsonSerializer.Serialize(value, ApiJson.Options), ct);

    public async Task ExecuteAsync(string mode, CancellationToken ct)
    {
        if (mode == "live") { await LiveAsync(ct); return; }
        if (mode.StartsWith("parser-", StringComparison.Ordinal)) { await ParserFaultAsync(mode, ct); return; }
        if (mode != "run") { await RestartAsync(mode, ct); return; }
        await RoleAndSuccessAsync(ct);
        await ScheduledAsync(ct);
        foreach (var action in new[] { "queued_cancel", "cancel", "revoke", "disable", "lease_loss" })
            await InterruptedAsync(action, ct);
        await SaveAsync("result.json", new { passed = true, network = "synthetic_only", realHttpTls = true,
            realJobRunner = true, realSessionFactory = true, realClock = true, cases }, ct);
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, cases = cases.Count }));
    }

    private async Task RoleAndSuccessAsync(CancellationToken ct)
    {
        network.Reset(false); var item = await NativeCase.CreateAsync(api, config.ImageId, ct);
        using var reader = new NativeApi(factory.Client(certificate)); await reader.LoginAsync("Reader", ct);
        await reader.SendAsync(HttpMethod.Post, item.Path + "/managed-runs", item.QueueBody, "Problem", ct, HttpStatusCode.Forbidden);
        await api.SendAsync(HttpMethod.Post, item.Path + "/managed-runs", item.QueueBody, "Problem", ct, HttpStatusCode.Forbidden, false);
        Require(network.Calls == 0, "rejected_request_executed_network");
        var queued = await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
        Require(queued.GetProperty("state").GetString() == "queued", "queued_state_required");
        Require(await Runner.RunOnceAsync(ct), "job_not_claimed");
        var completed = await AssertRunAsync(item, "partial", true, ct);
        var execution = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
        Require(execution.GetProperty("normalizations").GetInt32() > 1, "real_parser_rounds_required");
        var before = execution.GetRawText(); var calls = network.Calls;
        await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
        Require(!await Runner.RunOnceAsync(ct), "replay_claimed_another_job");
        Require((await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct)).GetRawText() == before && network.Calls == calls,
            "replay_repeated_effects");
        var audit = await api.GetAsync($"/api/v1/organizations/{item.Org}/audit-events?limit=100", "AuditEventPage", ct);
        foreach (var action in new[] { "external.managed_queued", "external.managed_started", "external.managed_report" })
            Require(audit.GetProperty("items").EnumerateArray().Count(x => x.GetProperty("action").GetString() == action) == 1, "audit_identity_mismatch");
        cases.Add(new { name = "roles_csrf_native_success_replay", state = completed.GetProperty("state").GetString(), normalizations = execution.GetProperty("normalizations").GetInt32() });
    }

    private async Task ScheduledAsync(CancellationToken ct)
    {
        network.Reset(false); var item = await NativeCase.CreateAsync(api, config.ImageId, ct);
        var anchor = DateTimeOffset.UtcNow.AddSeconds(2);
        var schedule = await api.CreateAsync(item.Path + "/schedules", new { idempotencyKey = Guid.NewGuid(), scopeId = item.Scope,
            scopeRevision = 1, cadence = "weekly", firstDueAt = UtcTimeConverter.Format(anchor) }, "ExternalSchedule", ct);
        await Task.Delay(TimeSpan.FromSeconds(3), ct);
        var dispatcher = factory.Services.GetRequiredService<ExternalScheduleDispatcher>(); await dispatcher.DispatchAsync(item.Org, ct);
        var path = item.Path + "/schedules/" + schedule.GetProperty("id").GetGuid();
        var planned = await api.GetAsync(path, "ExternalSchedule", ct);
        var id = planned.GetProperty("lastRunId").GetGuid(); Require(planned.GetProperty("lastOutcome").GetString() == "queued", "schedule_not_queued");
        await dispatcher.DispatchAsync(item.Org, ct);
        Require((await api.GetAsync(path, "ExternalSchedule", ct)).GetProperty("lastRunId").GetGuid() == id, "slot_queued_twice");
        await api.SendAsync(HttpMethod.Post, path + "/disable", null, "ExternalSchedule", ct);
        Require(await Runner.RunOnceAsync(ct), "scheduled_job_not_claimed");
        await AssertRunAsync(item with { Run = id }, "partial", true, ct);
        cases.Add(new { name = "schedule_slot_disable_does_not_cancel_queued_run", state = "partial" });
    }

    private async Task InterruptedAsync(string action, CancellationToken ct)
    {
        network.Reset(true); var item = await NativeCase.CreateAsync(api, config.ImageId, ct);
        await api.CreateAsync(item.Path + "/managed-runs", item.QueueBody, "ExternalRun", ct);
        if (action == "queued_cancel")
        {
            await api.SendAsync(HttpMethod.Post, item.RunPath + "/cancel", null, "ExternalExecution", ct);
            Require(await Runner.RunOnceAsync(ct), "cancel_job_not_claimed");
            Require(network.Calls == 0, "queued_cancel_opened_network");
        }
        else
        {
            var work = Runner.RunOnceAsync(ct);
            await network.Started.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
            var execution = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
            Require(execution.GetProperty("normalizations").GetInt32() >= 1, "cancel_requires_real_parser_round");
            if (action == "lease_loss") await FenceAsync(item, ct);
            else if (action == "disable") await api.SendAsync(HttpMethod.Post, $"/api/v1/organizations/{item.Org}/lifecycle",
                new { action = "disable", reason = "Native synthetic qualification", idempotencyKey = Guid.NewGuid() }, "Organization", ct);
            else await api.SendAsync(HttpMethod.Post, action == "cancel" ? item.RunPath + "/cancel" : item.Path + $"/scopes/{item.Scope}/revisions/1/revoke",
                null, action == "cancel" ? "ExternalExecution" : "ExternalScope", ct);
            await network.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Require(await work.WaitAsync(TimeSpan.FromSeconds(10), ct), "interrupted_job_not_finished");
        }
        await AssertRunAsync(item, action == "lease_loss" ? "running" : "cancelled", false, ct);
        if (action == "lease_loss")
        {
            var before = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
            var due = before.GetProperty("deadlineAt").GetDateTimeOffset();
            await SaveAsync("progress.json", new { stage = "waiting_real_execution_deadline", deadlineAt = due }, ct);
            var wait = due - DateTimeOffset.UtcNow + TimeSpan.FromSeconds(1);
            Require(wait < TimeSpan.FromMinutes(2), "unexpected_execution_deadline");
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
            network.Reset(false); Require(await Runner.RunOnceAsync(ct), "fenced_job_not_reclaimed");
            await AssertRunAsync(item, "failed", false, ct); Require(network.Calls == 0, "expired_reclaim_repeated_io");
            var after = await api.GetAsync(item.RunPath + "/execution", "ExternalExecution", ct);
            Require(after.GetProperty("deadlineAt").GetDateTimeOffset() == due
                && after.GetProperty("normalizations").GetInt32() == before.GetProperty("normalizations").GetInt32()
                && after.GetProperty("reasonCode").GetString() == "execution_deadline", "deadline_was_replenished");
        }
        cases.Add(new { name = action, networkCalls = network.Calls, sourceKind = (string?)null });
    }

    private async Task<JsonElement> AssertRunAsync(NativeCase item, string state, bool managed, CancellationToken ct)
    {
        var run = await api.GetAsync(item.RunPath, "ExternalRun", ct);
        Require(run.GetProperty("state").GetString() == state, "run_state_mismatch");
        Require(managed ? run.GetProperty("sourceKind").GetString() == "managed_runner" : run.GetProperty("sourceKind").ValueKind == JsonValueKind.Null,
            "run_provenance_mismatch");
        await using var db = await Scopes.OrganizationAsync(item.Org, ct);
        await using var query = new NpgsqlCommand("select report::text from external_run where organization_id=@org and id=@id", db.Connection, db.Transaction);
        query.Parameters.AddWithValue("org", item.Org); query.Parameters.AddWithValue("id", item.Run);
        var stored = await query.ExecuteScalarAsync(ct);
        Require(managed ? stored is string : stored is DBNull, "stored_evidence_mismatch");
        return run;
    }

    private async Task FenceAsync(NativeCase item, CancellationToken ct)
    {
        await using var db = await Scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand("update job set lease_token=lease_token+1,lease_until=@now where organization_id=@org and type='external_dns' and input_id=@run", db.Connection, db.Transaction);
        command.Parameters.AddWithValue("org", item.Org); command.Parameters.AddWithValue("run", item.Run.ToString());
        command.Parameters.AddWithValue("now", DateTimeOffset.UtcNow.AddSeconds(-1));
        Require(await command.ExecuteNonQueryAsync(ct) == 1, "fault_injection_job_not_found"); await db.CommitAsync(ct);
    }

    public async ValueTask DisposeAsync() { api.Dispose(); await factory.DisposeAsync(); certificate.Dispose(); }
}
