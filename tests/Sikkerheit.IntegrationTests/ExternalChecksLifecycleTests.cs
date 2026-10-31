using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalChecksLifecycleTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task RunJobs(ApiFactory factory)
    {
        var runner = factory.Services.GetRequiredService<JobRunner>();
        while (await runner.RunOnceAsync(Ct)) { }
    }

    [Fact]
    public async Task Normal_export_contains_the_four_external_tables_and_manifest_hashes_then_deletion_erases_them()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        Assert.Equal(HttpStatusCode.OK, (await f.ImportAsync()).Status);
        Assert.Equal(HttpStatusCode.OK, (await f.Admin.PostAsync(f.OrganizationPath + "/lifecycle",
            new { action = "disable", reason = "Synthetic offboarding", idempotencyKey = Guid.NewGuid() })).Status);
        var exported = await f.Admin.PostAsync(f.OrganizationPath + "/exports", new { idempotencyKey = Guid.NewGuid() }, "OrganizationExport");
        Assert.Equal(HttpStatusCode.Accepted, exported.Status);
        await RunJobs(f.Factory);
        var file = await f.Admin.DownloadAsync(f.OrganizationPath + $"/exports/{exported.Body.GetProperty("id").GetGuid()}/download");
        Assert.Equal(HttpStatusCode.OK, file.Status);
        using (var zip = new ZipArchive(new MemoryStream(file.Body), ZipArchiveMode.Read))
        {
            using var manifestStream = zip.GetEntry("manifest.json")!.Open();
            using var manifest = await JsonDocument.ParseAsync(manifestStream, cancellationToken: Ct);
            foreach (var table in new[] { "external_asset", "external_profile", "external_scope", "external_run" })
            {
                var path = $"data/{table}.jsonl";
                var entry = Assert.Single(manifest.RootElement.GetProperty("files").EnumerateArray(),
                    item => item.GetProperty("path").GetString() == path);
                using var content = new MemoryStream();
                await using var stream = zip.GetEntry(path)!.Open(); await stream.CopyToAsync(content, Ct);
                Assert.Equal(entry.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(content.ToArray())));
                content.Position = 0;
                using var row = await JsonDocument.ParseAsync(content, cancellationToken: Ct);
                Assert.Equal(f.Org, row.RootElement.GetProperty("organization_id").GetGuid());
                if (table == "external_run") Assert.Equal("operator_provided", row.RootElement.GetProperty("source_kind").GetString());
            }
        }
        var scheduled = await f.Admin.PostAsync(f.OrganizationPath + "/lifecycle",
            new { action = "schedule_deletion", reason = "Synthetic offboarding", idempotencyKey = Guid.NewGuid() }, "Organization");
        Assert.Equal(HttpStatusCode.OK, scheduled.Status);
        f.Factory.Clock.Set(scheduled.Body.GetProperty("deletionDueAt").GetDateTimeOffset().AddMinutes(1));
        await f.Factory.Services.GetRequiredService<Scheduler>().RunOnceAsync(Ct);
        await RunJobs(f.Factory);
        var admin = await StaffClient.SignInAsync(f.Factory, "Admin");
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync(f.Path + $"/runs/{f.Run}")).Status);
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using var db = await scopes.OrganizationAsync(f.Org, Ct);
        await using var count = new NpgsqlCommand("""
            select (select count(*) from external_asset)+(select count(*) from external_profile)
                 +(select count(*) from external_scope)+(select count(*) from external_run)
            """, db.Connection, db.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task Automatic_retention_respects_the_exact_cutoff_and_keeps_the_authorization_history()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        Assert.Equal(HttpStatusCode.OK, (await f.ImportAsync()).Status);
        var run = await f.Admin.GetAsync(f.Path + $"/runs/{f.Run}", "ExternalRun");
        var created = run.Body.GetProperty("createdAt").GetDateTimeOffset();
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        for (var pass = 0; pass < 2; pass++)
        {
            f.Factory.Clock.Freeze(created.AddDays(90).AddTicks(pass * 10));
            await using (var db = await scopes.OrganizationAsync(f.Org, Ct))
            {
                await JobQueue.EnqueueAsync(db, "retention_purge", f.Org, null, "external-retention-" + pass, f.Factory.Clock.GetUtcNow(), Ct);
                await db.CommitAsync(Ct);
            }
            await RunJobs(f.Factory);
            var admin = await StaffClient.SignInAsync(f.Factory, "Admin");
            var answer = await admin.GetAsync(f.Path + $"/runs/{f.Run}", pass == 0 ? "ExternalRun" : null);
            Assert.Equal(pass == 0 ? HttpStatusCode.OK : HttpStatusCode.NotFound, answer.Status);
            foreach (var suffix in new[] { $"/assets/{f.Asset}", $"/profiles/{f.Profile}/revisions/1", $"/scopes/{f.Scope}/revisions/1" })
                Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync(f.Path + suffix)).Status);
            var audit = await admin.GetAsync(f.OrganizationPath + "/audit-events?limit=100", "AuditEventPage");
            var summary = audit.Body.GetProperty("items").EnumerateArray().First(e => e.GetProperty("action").GetString() == "retention.purge_summary");
            Assert.Equal(pass, summary.GetProperty("details").GetProperty("deleted").GetProperty("external_run").GetInt32());
        }
    }

    [Fact]
    public async Task Concurrent_asset_creation_cannot_exceed_the_organization_quota()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using (var db = await scopes.OrganizationAsync(f.Org, Ct))
        {
            await using var seed = new NpgsqlCommand("""
                insert into external_asset(organization_id,id,kind,host,revision,status,created_at,updated_at,created_by)
                select @org,gen_random_uuid(),'domain','quota-'||i||'.test',1,'active',@now,@now,@actor
                from generate_series(1,1998) i
                """, db.Connection, db.Transaction);
            seed.Parameters.AddWithValue("org", f.Org); seed.Parameters.AddWithValue("now", f.Factory.Clock.GetUtcNow());
            seed.Parameters.AddWithValue("actor", f.Admin.EntraUserId);
            Assert.Equal(1998, await seed.ExecuteNonQueryAsync(Ct)); await db.CommitAsync(Ct);
        }
        var answers = await Task.WhenAll(new[] { "last-one.test", "last-two.test" }.Select(host =>
            f.Admin.PostAsync(f.Path + "/assets", new { idempotencyKey = Guid.NewGuid(),
                target = new { kind = "domain", host, service = (string?)null, port = (int?)null } }, "ExternalAsset")));
        Assert.Single(answers, a => a.Status == HttpStatusCode.Created);
        Assert.Single(answers, a => a.Status == HttpStatusCode.UnprocessableEntity);
        await using var verify = await scopes.OrganizationAsync(f.Org, Ct);
        await using var count = new NpgsqlCommand("select count(*) from external_asset where status='active'", verify.Connection, verify.Transaction);
        Assert.Equal(2000L, await count.ExecuteScalarAsync(Ct));
    }
}
