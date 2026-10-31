using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalScheduleApiTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Authorization_alone_never_schedules_a_scan_and_disabled_defaults_reject_explicit_schedule()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres, managedProfile: true);
        await f.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
        var runs = await f.Admin.GetAsync(f.Path + "/runs", "ExternalRunPage");
        Assert.All(runs.Body.GetProperty("items").EnumerateArray(), r => Assert.Equal("operator", r.GetProperty("executionMode").GetString()));
        var schedules = await f.Admin.GetAsync(f.Path + "/schedules", "ExternalSchedulePage");
        Assert.Empty(schedules.Body.GetProperty("items").EnumerateArray());
        var denied = await f.Admin.PostAsync(f.Path + "/schedules", new { idempotencyKey = Guid.NewGuid(), scopeId = f.Scope,
            scopeRevision = 1, cadence = "daily", firstDueAt = f.Factory.Clock.GetUtcNow().AddMinutes(5) });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, denied.Status);
    }

    [Fact]
    public async Task Create_read_page_retry_and_disable_keep_one_intent_and_one_audit_each()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var body = f.Body();
        var first = await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", body, "ExternalSchedule");
        Assert.Equal(HttpStatusCode.Created, first.Status);
        var replay = await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", body, "ExternalSchedule");
        Assert.Equal(first.Body.GetRawText(), replay.Body.GetRawText());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", f.Body())).Status);
        var id = first.Body.GetProperty("id").GetGuid();
        var reader = await StaffClient.SignInAsync(f.Api.Factory, "Reader");
        Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync(f.Api.Path + $"/schedules/{id}", "ExternalSchedule")).Status);
        var page = await reader.GetAsync(f.Api.Path + "/schedules?limit=1", "ExternalSchedulePage");
        Assert.Single(page.Body.GetProperty("items").EnumerateArray());
        var path = f.Api.Path + $"/schedules/{id}/disable";
        var disabled = await f.Api.Admin.SendAsync(HttpMethod.Post, path, null, "ExternalSchedule");
        Assert.Equal(HttpStatusCode.OK, disabled.Status);
        Assert.Equal(disabled.Body.GetRawText(), (await f.Api.Admin.SendAsync(HttpMethod.Post, path, null, "ExternalSchedule")).Body.GetRawText());
        await f.TickAsync(); Assert.Equal(0, f.Runner.Calls); Assert.Equal(1L, await f.CountAsync("external_run"));
        await f.CreateScheduleAsync();
        var audit = await f.Api.AuditAsync();
        Assert.Equal(2, audit.Count(e => e.GetProperty("action").GetString() == "external.schedule_create"));
        Assert.Single(audit, e => e.GetProperty("action").GetString() == "external.schedule_disable");
    }

    [Fact]
    public async Task Admin_roles_csrf_closed_body_and_foreign_ids_are_enforced()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var row = await f.CreateScheduleAsync(); var id = row.GetProperty("id").GetGuid();
        foreach (var role in new[] { "Technician", "Reader" })
        {
            var staff = await StaffClient.SignInAsync(f.Api.Factory, role);
            Assert.Equal(HttpStatusCode.Forbidden, (await staff.PostAsync(f.Api.Path + "/schedules", f.Body())).Status);
            Assert.Equal(HttpStatusCode.Forbidden, (await staff.SendAsync(HttpMethod.Post, f.Api.Path + $"/schedules/{id}/disable", null, null)).Status);
        }
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", f.Body(), csrf: false)).Status);
        var raw = JsonSerializer.Serialize(f.Body());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + "/schedules",
            raw[..^1] + ",\"cadence\":\"weekly\"}", null)).Status);
        var other = await f.Api.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        var path = $"/api/v1/organizations/{other.Body.GetProperty("id").GetGuid()}/external-checks";
        Assert.Equal(HttpStatusCode.NotFound, (await f.Api.Admin.GetAsync(path + $"/schedules/{id}")).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Api.Admin.PostAsync(path + "/schedules", f.Body())).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Api.Admin.SendAsync(HttpMethod.Post, path + $"/schedules/{id}/disable", null, null)).Status);
    }

    [Theory]
    [InlineData("past")]
    [InlineData("expired")]
    [InlineData("hourly")]
    [InlineData("wrong_revision")]
    public async Task Invalid_or_unbounded_schedule_definition_is_rejected(string mode)
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var first = mode == "past" ? f.Now.AddMinutes(-1) : mode == "expired" ? f.Now.AddDays(31) : f.Now;
        var raw = JsonSerializer.Serialize(f.Body(cadence: mode == "hourly" ? "hourly" : "daily", first: first));
        if (mode == "wrong_revision") raw = raw.Replace("\"scopeRevision\":1", "\"scopeRevision\":2", StringComparison.Ordinal);
        var result = await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + "/schedules", raw, null);
        Assert.Equal(mode == "wrong_revision" ? HttpStatusCode.NotFound : HttpStatusCode.UnprocessableEntity, result.Status);
        Assert.Equal(0L, await f.CountAsync("external_schedule"));
    }

    [Fact]
    public async Task Changed_idempotency_payload_conflicts_and_retry_after_dispatch_does_not_create_another_intent()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres); var key = Guid.NewGuid(); var body = f.Body(key);
        var first = await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", body, "ExternalSchedule");
        Assert.Equal(HttpStatusCode.Created, first.Status); await f.TickAsync();
        Assert.Equal(first.Body.GetRawText(), (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", body, "ExternalSchedule")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.Conflict, (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", f.Body(key, "weekly"))).Status);
        Assert.Equal(1L, await f.CountAsync("external_schedule")); Assert.Equal(1L, await f.CountAsync("external_execution"));
    }

    [Fact]
    public async Task Cursor_pages_cover_the_history_and_cannot_be_reused_for_runs_or_a_different_organization()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var ids = new HashSet<Guid>();
        for (var i = 0; i < 3; i++) ids.Add((await f.CreateScheduleAsync(scope: await f.NewScopeAsync())).GetProperty("id").GetGuid());
        string? cursor = null; var seen = new HashSet<Guid>(); string? firstCursor = null;
        do
        {
            var page = await f.Api.Admin.GetAsync(f.Api.Path + "/schedules?limit=1" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)), "ExternalSchedulePage");
            Assert.Equal(HttpStatusCode.OK, page.Status);
            Assert.True(seen.Add(Assert.Single(page.Body.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid()));
            cursor = page.Body.GetProperty("nextCursor").GetString(); firstCursor ??= cursor;
        } while (cursor is not null);
        Assert.True(ids.SetEquals(seen));
        Assert.Equal(HttpStatusCode.BadRequest, (await f.Api.Admin.GetAsync(f.Api.Path + "/runs?cursor=" + Uri.EscapeDataString(firstCursor!))).Status);
        var other = await f.Api.Admin.PostAsync("/api/v1/organizations", new { name = "Cursor other", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        Assert.Equal(HttpStatusCode.BadRequest, (await f.Api.Admin.GetAsync($"/api/v1/organizations/{other.Body.GetProperty("id").GetGuid()}/external-checks/schedules?cursor="
            + Uri.EscapeDataString(firstCursor!))).Status);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Api.Admin.GetAsync(f.Api.Path + "/schedules?limit=101")).Status);
    }

    [Fact]
    public async Task A_future_authorization_only_runs_at_its_explicit_future_anchor()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres); var first = f.Now.AddHours(1);
        var scope = await f.Api.Admin.PostAsync(f.Api.Path + "/scopes", new { idempotencyKey = Guid.NewGuid(), assetId = f.Api.Asset,
            assetRevision = 1, profileId = f.Api.Profile, profileRevision = 1, authorizedFrom = UtcTimeConverter.Format(first),
            expiresAt = UtcTimeConverter.Format(first.AddDays(2)), authorityReference = "future-intent" }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, scope.Status); var scopeId = scope.Body.GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules", f.Body(scope: scopeId))).Status);
        var row = await f.CreateScheduleAsync(first: first, scope: scopeId);
        await f.TickAsync(); Assert.Equal(0L, await f.CountAsync("external_execution"));
        f.Api.Factory.Clock.Freeze(first); await f.TickAsync();
        Assert.Equal("queued", (await f.GetAsync(row.GetProperty("id").GetGuid())).GetProperty("lastOutcome").GetString());
    }

    [Fact]
    public async Task Manual_profile_metadata_does_not_grant_managed_recurrence()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var profile = await f.Api.Admin.PostAsync(f.Api.Path + "/profiles", new { idempotencyKey = Guid.NewGuid(), adapter = "checkdmarc",
            toolVersion = "6.0.4", toolSha256 = new string('d', 64), rulesRevision = "sha256:" + new string('b', 64), checks = new[] { "spf", "dmarc" } }, "ExternalProfile");
        Assert.Equal(HttpStatusCode.Created, profile.Status);
        var scope = await f.Api.Admin.PostAsync(f.Api.Path + "/scopes", new { idempotencyKey = Guid.NewGuid(), assetId = f.Api.Asset,
            assetRevision = 1, profileId = profile.Body.GetProperty("id").GetGuid(), profileRevision = 1,
            authorizedFrom = UtcTimeConverter.Format(f.Now), expiresAt = UtcTimeConverter.Format(f.Now.AddDays(3)), authorityReference = "unapproved" }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, scope.Status);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Api.Admin.PostAsync(f.Api.Path + "/schedules",
            f.Body(scope: scope.Body.GetProperty("id").GetGuid()))).Status);
        Assert.Equal(0L, await f.CountAsync("external_schedule"));
    }

    [Fact]
    public async Task Active_schedule_quota_is_checked_under_the_same_organization_lock_as_creation()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        await f.ExecuteAsync("""
            with seeded as (
                insert into external_scope(organization_id,id,revision,asset_id,asset_revision,profile_id,profile_revision,
                    authorized_from,expires_at,authority_reference,created_at,created_by)
                select organization_id,gen_random_uuid(),1,asset_id,asset_revision,profile_id,profile_revision,
                    authorized_from,expires_at,authority_reference,created_at,created_by
                from external_scope cross join generate_series(1,199) where id=@scope returning id
            ) insert into external_schedule(organization_id,id,scope_id,scope_revision,cadence,first_due_at,next_due_at,created_at,created_by)
            select @org,gen_random_uuid(),id,1,'daily',@now,@now,@now,@actor from seeded
            """);
        var other = await f.NewScopeAsync();
        var answers = await Task.WhenAll(new[] { f.Scope, other }.Select(scope =>
            f.Api.Admin.PostAsync(f.Api.Path + "/schedules", f.Body(scope: scope))));
        Assert.Single(answers, a => a.Status == HttpStatusCode.Created);
        Assert.Single(answers, a => a.Status == HttpStatusCode.UnprocessableEntity);
        Assert.Equal(200L, await f.CountAsync("external_schedule"));
    }
}
