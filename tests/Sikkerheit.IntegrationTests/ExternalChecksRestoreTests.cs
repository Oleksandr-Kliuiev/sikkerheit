using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Logical restore replay on a populated synthetic database, independent of provider backup qualification.</summary>
public sealed class ExternalChecksRestoreTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_real_database_clone_that_lost_a_revocation_is_blocked_by_restore_quarantine()
    {
        string sourceConnection, json, root, path;
        Guid run;
        DateTimeOffset now;
        await using (var source = await ExternalApiFixture.CreateAsync(postgres))
        {
            sourceConnection = source.Factory.ConnectionString; json = source.Report().ToJsonString();
            root = source.Path; path = root + $"/scopes/{source.Scope}/revisions/1";
            run = source.Run; now = source.Factory.Clock.GetUtcNow();
        }
        // Snapshot T still contains the active authorization; the live revocation happens afterwards.
        // Close the source host before cloning: the fixture terminates all source database sessions.
        var clonedConnection = await postgres.CloneDatabaseAsync(sourceConnection);
        await using var live = new ApiFactory(sourceConnection);
        live.Clock.Set(now.AddSeconds(1));
        var liveAdmin = await StaffClient.SignInAsync(live, "Admin");
        Assert.Equal(HttpStatusCode.OK, (await liveAdmin.PostAsync(path + "/revoke", new { }, "ExternalScope")).Status);
        await using var restored = new ApiFactory(clonedConnection);
        restored.Clock.Set(now.AddMinutes(1));
        var admin = await StaffClient.SignInAsync(restored, "Admin");
        var before = await admin.GetAsync(path, "ExternalScope");
        Assert.Equal(System.Text.Json.JsonValueKind.Null, before.Body.GetProperty("revokedAt").ValueKind);
        Assert.Equal(System.Text.Json.JsonValueKind.Null, before.Body.GetProperty("quarantinedAt").ValueKind);
        var replay = await restored.Services.GetRequiredService<RestoreReplay>().RunAsync(
            new RestoreOptions(restored.Clock.GetUtcNow().AddMinutes(-2), Drill: true), Ct);
        Assert.True(replay.Verification.Passed, string.Join("; ", replay.Verification.Problems));
        var after = await admin.GetAsync(path, "ExternalScope");
        Assert.NotNull(after.Body.GetProperty("quarantinedAt").GetString());
        var tech = await StaffClient.SignInAsync(restored, "Technician");
        var denied = await tech.SendAsync(HttpMethod.Post, root + $"/runs/{run}/operator-report", json, null);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "validation_failed"), (denied.Status, denied.Code));
    }

    [Fact]
    public async Task Restore_quarantines_old_scopes_keeps_receipts_and_requires_fresh_admin_authorization()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var completed = f.Report();
        Assert.Equal(HttpStatusCode.OK, (await f.ImportAsync(completed)).Status);
        var pending = Guid.NewGuid();
        Assert.Equal(HttpStatusCode.Created, (await f.Technician.PostAsync(f.Path + "/runs",
            new { id = pending, scopeId = f.Scope, scopeRevision = 1 }, "ExternalRun")).Status);
        var pendingBody = f.Report(); pendingBody["runId"] = pending.ToString();
        var point = f.Factory.Clock.GetUtcNow().AddMinutes(-5);
        var replay = f.Factory.Services.GetRequiredService<RestoreReplay>();
        var report = await replay.RunAsync(new RestoreOptions(point, Drill: true), Ct);
        Assert.True(report.Verification.Passed, string.Join("; ", report.Verification.Problems));
        Assert.Contains(report.Steps, step => step.Name == "quarantine_external_scopes");
        var before = await f.Admin.GetAsync(f.Path + $"/scopes/{f.Scope}/revisions/1", "ExternalScope");
        Assert.NotNull(before.Body.GetProperty("quarantinedAt").GetString());
        var duplicate = await f.ImportAsync(completed);
        Assert.Equal(HttpStatusCode.OK, duplicate.Status);
        Assert.True(duplicate.Body.GetProperty("replayed").GetBoolean());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Technician.SendAsync(HttpMethod.Post,
            f.Path + $"/runs/{pending}/operator-report", pendingBody.ToJsonString(), null)).Status);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Technician.PostAsync(f.Path + "/runs",
            new { id = Guid.NewGuid(), scopeId = f.Scope, scopeRevision = 1 })).Status);
        var repeated = await replay.RunAsync(new RestoreOptions(point, Drill: true), Ct);
        Assert.True(repeated.Verification.Passed);
        var after = await f.Admin.GetAsync(f.Path + $"/scopes/{f.Scope}/revisions/1", "ExternalScope");
        Assert.Equal(before.Body.GetRawText(), after.Body.GetRawText());
        var audit = await f.Admin.GetAsync(f.OrganizationPath + "/audit-events?limit=100", "AuditEventPage");
        Assert.Single(audit.Body.GetProperty("items").EnumerateArray(), item =>
            item.GetProperty("action").GetString() == "restore.external_scopes_quarantined");
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using (var db = await scopes.OrganizationAsync(f.Org, Ct))
        {
            await using var clear = new NpgsqlCommand("update external_scope set quarantined_at=null where id=@id", db.Connection, db.Transaction);
            clear.Parameters.AddWithValue("id", f.Scope);
            Assert.Equal(PostgresErrorCodes.CheckViolation, (await Assert.ThrowsAsync<PostgresException>(() => clear.ExecuteNonQueryAsync(Ct))).SqlState);
        }
        var now = f.Factory.Clock.GetUtcNow();
        var approved = await f.Admin.PostAsync(f.Path + "/scopes", new { idempotencyKey = Guid.NewGuid(), assetId = f.Asset,
            assetRevision = 1, profileId = f.Profile, profileRevision = 1, authorizedFrom = UtcTimeConverter.Format(now),
            expiresAt = UtcTimeConverter.Format(now.AddDays(1)), authorityReference = "fresh-admin-review" }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, approved.Status);
        Assert.NotEqual(f.Scope, approved.Body.GetProperty("id").GetGuid());
        Assert.Equal(HttpStatusCode.Created, (await f.Technician.PostAsync(f.Path + "/runs",
            new { id = Guid.NewGuid(), scopeId = approved.Body.GetProperty("id").GetGuid(), scopeRevision = 1 }, "ExternalRun")).Status);
    }

    [Fact]
    public async Task Deletion_replay_erases_external_rows_even_when_the_restored_database_predates_offboarding()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        Assert.Equal(HttpStatusCode.OK, (await f.ImportAsync()).Status);
        var now = f.Factory.Clock.GetUtcNow();
        var record = new SecurityLogRecord(Guid.NewGuid(), "organization.delete", f.Org, "organization", f.Org.ToString(), now,
            "synthetic-deletion-after-restore-point", f.Admin.EntraUserId);
        await f.Factory.Services.GetRequiredService<ISecurityLog>().AppendAsync(record, Ct);
        var replay = f.Factory.Services.GetRequiredService<RestoreReplay>();
        var report = await replay.RunAsync(new RestoreOptions(now.AddMinutes(-1), Drill: false), Ct);
        Assert.True(report.Verification.Passed, string.Join("; ", report.Verification.Problems));
        Assert.Contains(report.Records, row => row.Id == record.Id && row.Outcome == "applied");
        var repeated = await replay.RunAsync(new RestoreOptions(now.AddMinutes(-1), Drill: false), Ct);
        Assert.True(repeated.Verification.Passed);
        Assert.Contains(repeated.Records, row => row.Id == record.Id && row.Outcome == "already_satisfied");
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using var db = await scopes.OrganizationAsync(f.Org, Ct);
        await using var count = new NpgsqlCommand("""
            select (select count(*) from external_asset)+(select count(*) from external_profile)
                 +(select count(*) from external_scope)+(select count(*) from external_run)
            """, db.Connection, db.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct));
    }
}
