using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalScheduleLifecycleTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Normal_organization_export_hashes_the_schedule_and_deletion_erases_it()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var schedule = await f.CreateScheduleAsync(first: f.Now.AddHours(1));
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Admin.PostAsync(f.Api.OrganizationPath + "/lifecycle",
            new { action = "disable", reason = "Synthetic offboarding", idempotencyKey = Guid.NewGuid() })).Status);
        var exported = await f.Api.Admin.PostAsync(f.Api.OrganizationPath + "/exports", new { idempotencyKey = Guid.NewGuid() }, "OrganizationExport");
        Assert.Equal(HttpStatusCode.Accepted, exported.Status);
        while (await f.WorkAsync()) { }
        var file = await f.Api.Admin.DownloadAsync(f.Api.OrganizationPath + $"/exports/{exported.Body.GetProperty("id").GetGuid()}/download");
        Assert.Equal(HttpStatusCode.OK, file.Status);
        using (var zip = new ZipArchive(new MemoryStream(file.Body), ZipArchiveMode.Read))
        {
            const string path = "data/external_schedule.jsonl";
            using var manifest = await JsonDocument.ParseAsync(zip.GetEntry("manifest.json")!.Open(), cancellationToken: Ct);
            var item = Assert.Single(manifest.RootElement.GetProperty("files").EnumerateArray(), x => x.GetProperty("path").GetString() == path);
            await using var stream = zip.GetEntry(path)!.Open(); using var data = new MemoryStream(); await stream.CopyToAsync(data, Ct);
            Assert.Equal(item.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(data.ToArray())));
            using var row = JsonDocument.Parse(data.ToArray());
            Assert.Equal(f.Api.Org, row.RootElement.GetProperty("organization_id").GetGuid());
            Assert.Equal(schedule.GetProperty("id").GetGuid(), row.RootElement.GetProperty("id").GetGuid());
        }
        var deletion = await f.Api.Admin.PostAsync(f.Api.OrganizationPath + "/lifecycle",
            new { action = "schedule_deletion", reason = "Synthetic offboarding", idempotencyKey = Guid.NewGuid() }, "Organization");
        Assert.Equal(HttpStatusCode.OK, deletion.Status);
        f.Api.Factory.Clock.Freeze(deletion.Body.GetProperty("deletionDueAt").GetDateTimeOffset().AddMinutes(1));
        await f.Api.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
        while (await f.WorkAsync()) { }
        Assert.Equal(0L, await f.CountAsync("external_schedule")); Assert.Equal(0, f.Runner.Calls);
    }

    [Fact]
    public async Task A_cloned_database_that_lost_a_disable_requires_restore_quarantine_and_cannot_run_its_old_schedule()
    {
        string connection; Guid org, id; DateTimeOffset now;
        await using (var f = await ExternalScheduleFixture.CreateAsync(postgres))
        {
            var schedule = await f.CreateScheduleAsync(); id = schedule.GetProperty("id").GetGuid();
            org = f.Api.Org; now = f.Now; connection = f.Api.Factory.ConnectionString;
        }
        var clone = await postgres.CloneDatabaseAsync(connection);
        var fake = new FakeExternalDns();
        await using var live = new ApiFactory(connection); fake.Configure(live); live.Clock.Freeze(now);
        var admin = await StaffClient.SignInAsync(live, "Admin");
        var path = $"/api/v1/organizations/{org}/external-checks/schedules/{id}";
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(HttpMethod.Post, path + "/disable", null, "ExternalSchedule")).Status);
        await using var restored = new ApiFactory(clone); fake.Configure(restored); restored.Clock.Freeze(now.AddMinutes(1));
        var reader = await StaffClient.SignInAsync(restored, "Reader");
        var before = await reader.GetAsync(path, "ExternalSchedule");
        Assert.Equal(JsonValueKind.Null, before.Body.GetProperty("disabledAt").ValueKind);
        var replay = restored.Services.GetRequiredService<RestoreReplay>();
        var options = new RestoreOptions(now.AddMinutes(-5), Drill: true);
        var report = await replay.RunAsync(options, Ct);
        Assert.True(report.Verification.Passed, string.Join("; ", report.Verification.Problems));
        var after = await reader.GetAsync(path, "ExternalSchedule");
        Assert.NotNull(after.Body.GetProperty("quarantinedAt").GetString());
        await restored.Services.GetRequiredService<ExternalScheduleDispatcher>().DispatchAsync(org, Ct);
        Assert.Equal(after.Body.GetRawText(), (await reader.GetAsync(path, "ExternalSchedule")).Body.GetRawText());
        Assert.True((await replay.RunAsync(options, Ct)).Verification.Passed);
        Assert.Equal(after.Body.GetRawText(), (await reader.GetAsync(path, "ExternalSchedule")).Body.GetRawText());
        var scopes = restored.Services.GetRequiredService<DbScopes>();
        await using var db = await scopes.OrganizationAsync(org, Ct);
        await using var count = new NpgsqlCommand("select count(*) from external_execution", db.Connection, db.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct)); Assert.Equal(0, fake.Calls);
        await using var clear = new NpgsqlCommand("update external_schedule set quarantined_at=null where id=@id", db.Connection, db.Transaction);
        clear.Parameters.AddWithValue("id", id);
        Assert.Equal(PostgresErrorCodes.CheckViolation, (await Assert.ThrowsAsync<PostgresException>(() => clear.ExecuteNonQueryAsync(Ct))).SqlState);
    }

    [Theory]
    [InlineData("cadence='weekly'")]
    [InlineData("first_due_at=first_due_at+interval '1 hour'")]
    [InlineData("disabled_at=null,disabled_by=null")]
    public async Task The_database_rejects_rewriting_or_reenabling_an_explicit_intent(string mutation)
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + $"/schedules/{id}/disable", null, "ExternalSchedule")).Status);
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        await using var command = new NpgsqlCommand($"update external_schedule set {mutation} where id=@id", db.Connection, db.Transaction);
        command.Parameters.AddWithValue("id", id);
        Assert.Equal(PostgresErrorCodes.CheckViolation, (await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Ct))).SqlState);
    }

    [Fact]
    public async Task Evidence_retention_removes_the_run_without_breaking_or_rewinding_the_schedule_watermark()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var id = (await f.CreateScheduleAsync()).GetProperty("id").GetGuid();
        await f.TickAsync(); Assert.True(await f.WorkAsync()); var before = await f.GetAsync(id);
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            var future = f.Now.AddDays(91);
            Assert.Equal(2, await ExternalData.PurgeRunsAsync(db, new(future, future.AddDays(-90), future.AddDays(-365)), Ct));
            await db.CommitAsync(Ct);
        }
        Assert.Equal(0L, await f.CountAsync("external_execution"));
        Assert.Equal(before.GetRawText(), (await f.GetAsync(id)).GetRawText());
        await f.TickAsync(); Assert.Equal(0L, await f.CountAsync("external_execution")); Assert.Equal(1, f.Runner.Calls);
    }
}
