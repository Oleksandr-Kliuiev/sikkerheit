using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalScheduleDispatchTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Concurrent_ticks_queue_one_slot_and_the_signed_worker_completes_one_run()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        await Task.WhenAll(f.TickAsync(), f.TickAsync());
        var row = await f.GetAsync(id);
        Assert.Equal("queued", row.GetProperty("lastOutcome").GetString());
        Assert.Equal(f.Now.AddDays(1), row.GetProperty("nextDueAt").GetDateTimeOffset());
        var runId = row.GetProperty("lastRunId").GetGuid();
        Assert.Equal(2L, await f.CountAsync("external_run")); Assert.Equal(1L, await f.CountAsync("external_execution"));
        Assert.True(await f.WorkAsync()); Assert.False(await f.WorkAsync()); Assert.Equal(1, f.Runner.Calls);
        var run = await f.Api.Admin.GetAsync(f.Api.Path + $"/runs/{runId}", "ExternalRun");
        Assert.Equal("completed", run.Body.GetProperty("state").GetString());
        Assert.Equal("managed_runner", run.Body.GetProperty("sourceKind").GetString());
        await f.TickAsync(); Assert.Equal(row.GetRawText(), (await f.GetAsync(id)).GetRawText());
        Assert.Single(await f.Api.AuditAsync(), e => e.GetProperty("action").GetString() == "external.schedule_slot");
    }

    [Fact]
    public async Task Restart_coalesces_three_weeks_to_one_current_slot_without_a_probe_storm()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var first = f.Now; var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        f.Api.Factory.Clock.Freeze(first.AddDays(21).AddMinutes(5));
        await f.TickAsync();
        var row = await f.GetAsync(id);
        Assert.Equal(first.AddDays(21), row.GetProperty("lastDueAt").GetDateTimeOffset());
        Assert.Equal(first.AddDays(22), row.GetProperty("nextDueAt").GetDateTimeOffset());
        Assert.Equal("queued", row.GetProperty("lastOutcome").GetString());
        Assert.Equal(1L, await f.CountAsync("external_execution"));
        var admin = await StaffClient.SignInAsync(f.Api.Factory, "Admin");
        var audit = await admin.GetAsync(f.Api.OrganizationPath + "/audit-events?limit=100", "AuditEventPage");
        var slot = Assert.Single(audit.Body.GetProperty("items").EnumerateArray(), e => e.GetProperty("action").GetString() == "external.schedule_slot");
        Assert.Equal(21, slot.GetProperty("details").GetProperty("skippedPeriods").GetInt32());
        Assert.True(await f.WorkAsync()); Assert.Equal(1, f.Runner.Calls);
    }

    [Fact]
    public async Task Late_slot_is_recorded_as_missed_and_never_creates_or_claims_a_result()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var first = f.Now; var id = (await f.CreateScheduleAsync("weekly")).GetProperty("id").GetGuid();
        f.Api.Factory.Clock.Freeze(first.AddMinutes(30)); await f.TickAsync();
        var row = await f.GetAsync(id);
        Assert.Equal("missed_window", row.GetProperty("lastOutcome").GetString());
        Assert.Equal(JsonValueKind.Null, row.GetProperty("lastRunId").ValueKind);
        Assert.Equal(first.AddDays(7), row.GetProperty("nextDueAt").GetDateTimeOffset());
        Assert.Equal(0L, await f.CountAsync("external_execution")); Assert.False(await f.WorkAsync());
        Assert.Equal(0, f.Runner.Calls);
        f.Api.Factory.Clock.Freeze(first.AddDays(7)); await f.TickAsync();
        Assert.Equal("queued", (await f.GetAsync(id)).GetProperty("lastOutcome").GetString());
    }

    [Theory]
    [InlineData("revoke", "scope_inactive")]
    [InlineData("scope_quarantine", "scope_inactive")]
    [InlineData("expiry", "scope_inactive")]
    [InlineData("retire", "scope_inactive")]
    [InlineData("schedule_quarantine", null)]
    [InlineData("inactive", null)]
    [InlineData("disabled_adapter", null)]
    [InlineData("approval", "approval_removed")]
    [InlineData("budget", "execution_budget")]
    public async Task Lifecycle_registry_and_budget_changes_block_new_execution(string change, string? outcome)
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var first = f.Now; var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        switch (change)
        {
            case "revoke": await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + $"/scopes/{f.Scope}/revisions/1/revoke", null, "ExternalScope"); break;
            case "scope_quarantine": await f.ExecuteAsync("update external_scope set quarantined_at=@now where id=@scope"); break;
            case "expiry": f.Api.Factory.Clock.Freeze(first.AddDays(30)); break;
            case "retire": await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + $"/assets/{f.Api.Asset}/retire", null, "ExternalAsset", ifMatch: "\"1\""); break;
            case "schedule_quarantine": await f.ExecuteAsync("update external_schedule set quarantined_at=@now"); break;
            case "inactive": await f.Api.Admin.PostAsync(f.Api.OrganizationPath + "/lifecycle", new { action = "disable", reason = "Synthetic", idempotencyKey = Guid.NewGuid() }); break;
            case "budget": await f.ExecuteAsync("insert into external_budget(organization_id,window_start,operation,used) values (@org,date_trunc('hour',@now),'start',40)"); break;
        }
        if (change is "approval" or "disabled_adapter")
            await new ExternalScheduleDispatcher(f.Scopes, change == "approval" ? new([]) : f.Api.Factory.Services.GetRequiredService<ExternalManagedRegistry>(),
                change == "disabled_adapter" ? new() : f.Api.Factory.Services.GetRequiredService<ExternalManagedOptions>(),
                f.Api.Factory.Clock, NullLogger<ExternalScheduleDispatcher>.Instance).DispatchAsync(f.Api.Org, Ct);
        else await f.TickAsync();
        var row = await f.GetAsync(id);
        Assert.Equal(outcome, row.GetProperty("lastOutcome").GetString());
        Assert.Equal(JsonValueKind.Null, row.GetProperty("lastRunId").ValueKind);
        Assert.Equal(0L, await f.CountAsync("external_execution")); Assert.False(await f.WorkAsync()); Assert.Equal(0, f.Runner.Calls);
    }

    [Fact]
    public async Task Existing_managed_execution_for_the_asset_skips_another_authorization_without_spending_a_start()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var schedule = await f.CreateScheduleAsync();
        Assert.Equal(HttpStatusCode.Created, (await f.Api.Technician.PostAsync(f.Api.Path + "/managed-runs",
            new { id = Guid.NewGuid(), scopeId = f.Api.Scope, scopeRevision = 1 }, "ExternalRun")).Status);
        await f.TickAsync();
        var row = await f.GetAsync(schedule.GetProperty("id").GetGuid());
        Assert.Equal("execution_active", row.GetProperty("lastOutcome").GetString());
        Assert.Equal(1L, await f.CountAsync("external_execution"));
        Assert.True(await f.WorkAsync()); Assert.Equal(1, f.Runner.Calls);
    }

    [Fact]
    public async Task Per_organization_tick_is_bounded_and_later_ticks_do_not_starve_remaining_due_schedules()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        for (var i = 0; i < 21; i++) await f.CreateScheduleAsync(scope: await f.NewScopeAsync());
        await f.TickAsync();
        var first = await f.Api.Admin.GetAsync(f.Api.Path + "/schedules", "ExternalSchedulePage");
        Assert.Equal(20, first.Body.GetProperty("items").EnumerateArray().Count(s => s.GetProperty("lastDueAt").ValueKind != JsonValueKind.Null));
        await f.TickAsync();
        var second = await f.Api.Admin.GetAsync(f.Api.Path + "/schedules", "ExternalSchedulePage");
        Assert.All(second.Body.GetProperty("items").EnumerateArray(), s => Assert.NotEqual(JsonValueKind.Null, s.GetProperty("lastDueAt").ValueKind));
        Assert.Equal(1L, await f.CountAsync("external_execution"));
    }

    [Fact]
    public async Task Main_scheduler_invokes_the_external_owner_after_platform_jobs_commit()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        await f.Api.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
        Assert.Equal("queued", (await f.GetAsync(id)).GetProperty("lastOutcome").GetString());
        Assert.Equal(1L, await f.CountAsync("external_execution")); Assert.Equal(0, f.Runner.Calls);
    }
}
