using Microsoft.EntityFrameworkCore;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Shared steps of the backup upload records (05 «Загрузка доказательств бэкапа»).</summary>
internal static class BackupUploadSteps
{
    public static CancellationToken Ct => AgentHost.Ct;

    public static string Utc(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");

    public static async Task<(Guid Id, string Secret)> CreateKeyAsync(AgentHost host, string label = "K3-HV01", Guid? org = null)
    {
        var created = await host.Admin.PostAsync($"/api/v1/organizations/{org ?? host.Org}/backup-upload-keys", new { label },
            "BackupUploadKey");
        Assert.Equal(HttpStatusCode.Created, created.Status);
        return (created.Body.GetProperty("id").GetGuid(), created.Body.GetProperty("uploadKey").GetString()!);
    }

    public static string Document(Guid org, DateTimeOffset observed, string job = "daily-vms", string status = "success",
        int? retention = null) => JsonSerializer.Serialize(new
    {
        schemaVersion = "backup-evidence-v1", organizationId = org, provider = "windows-eventlog",
        observedAt = observed.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"), complete = true,
        workloads = new[]
        {
            new
            {
                id = "veeam-vbr:k3-hv01:" + job, lastSuccessAt = observed.AddHours(-2).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                lastAttemptAt = observed.AddHours(-2).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"), lastAttemptStatus = status,
                retentionDays = retention, immutable = (bool?)null, lastRestoreTestAt = (string?)null, lastRestoreTestResult = "unknown",
            },
        },
    });

    public static Task<FakeAgent.Reply> UploadAsync(AgentHost host, string body, string header)
    {
        var agent = host.NewAgent();
        return agent.SendAsync("/api/v1/agent/backup-evidence", body, null, request =>
            request.Headers.TryAddWithoutValidation("Authorization", header));
    }

    public static Task<JsonObject?> EvidenceAsync(AgentHost host, JsonElement? declared = null) =>
        host.ReadAsync(scope => BackupUploads.EvidenceAsync(scope, declared, Ct));

    public static Task<long> CountAsync(AgentHost host, string sql) => host.ReadAsync(async scope =>
    {
        await using var command = new NpgsqlCommand(sql, scope.Connection, scope.Transaction);
        return (long)(await command.ExecuteScalarAsync(Ct))!;
    });
}

[Enforcement("agent_api")]
public sealed class BackupUploadApiInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private DateTimeOffset Now => _host.Clock.GetUtcNow();

    [Fact]
    [Invariant("INV-301")]
    public async Task Inv301_unknown_revoked_or_inactive_keys_store_nothing()
    {
        var body = BackupUploadSteps.Document(_host.Org, Now);
        var unknown = await BackupUploadSteps.UploadAsync(_host, body, "BackupUpload sikb_" + new string('A', 43));
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.UploadKeyInvalid), (unknown.Status, unknown.Code));
        var (keyId, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        Assert.Equal(HttpStatusCode.NoContent, (await BackupUploadSteps.UploadAsync(_host, body, "BackupUpload " + secret)).Status);
        Assert.Equal(HttpStatusCode.NoContent,
            (await _host.Admin.PostAsync($"/api/v1/organizations/{_host.Org}/backup-upload-keys/{keyId}/revoke", new { })).Status);
        var revoked = await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, Now.AddMinutes(1)), "BackupUpload " + secret);
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.UploadKeyInvalid), (revoked.Status, revoked.Code));
        Assert.Contains(_host.SecurityLog(), r => r.GetProperty("action").GetString() == "backup_upload_key.revoke");

        var (_, active) = await BackupUploadSteps.CreateKeyAsync(_host, "K3-HV02");
        Assert.Equal(HttpStatusCode.OK, (await _host.LifecycleAsync("disable")).Status);
        var inactive = await BackupUploadSteps.UploadAsync(_host, body, "BackupUpload " + active);
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.UploadKeyInvalid), (inactive.Status, inactive.Code));
        Assert.Equal(1L, await BackupUploadSteps.CountAsync(_host, "select count(*) from backup_evidence_upload"));
    }

    [Fact]
    [Invariant("INV-302")]
    public async Task Inv302_a_document_of_another_organization_is_refused()
    {
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        var reply = await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(Guid.NewGuid(), Now), "BackupUpload " + secret);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (reply.Status, reply.Code));
        Assert.Equal(0L, await BackupUploadSteps.CountAsync(_host, "select count(*) from backup_evidence_upload"));
    }

    [Fact]
    [Invariant("INV-303")]
    public async Task Inv303_an_upload_key_is_stored_as_a_hash_and_does_not_enroll_an_agent()
    {
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        Assert.Equal(0L, await BackupUploadSteps.CountAsync(_host, $"select count(*) from backup_upload_key where key_hash = '{secret}' or label = '{secret}'"));
        using var agent = _host.NewAgent();
        var reply = await agent.EnrollAsync(new FakeAgent.EnrollOptions { Key = secret });
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.EnrollmentKeyInvalid), (reply.Status, reply.Code));
        var withEnrollmentKey = await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, Now), "BackupUpload " + _host.KeySecret);
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.UploadKeyInvalid), (withEnrollmentKey.Status, withEnrollmentKey.Code));
    }

    [Fact]
    [Invariant("INV-304")]
    public async Task Inv304_an_older_document_does_not_replace_the_newer_one()
    {
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        var header = "BackupUpload " + secret;
        Assert.Equal(HttpStatusCode.NoContent, (await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, Now, "today"), header)).Status);
        Assert.Equal(HttpStatusCode.NoContent,
            (await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, Now.AddDays(-1), "yesterday"), header)).Status);
        var evidence = await BackupUploadSteps.EvidenceAsync(_host);
        Assert.Equal("veeam-vbr:k3-hv01:today", evidence!["workloads"]![0]!["id"]!.GetValue<string>());
    }
}

[Enforcement("worker")]
public sealed class BackupUploadWorkerInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-305")]
    public async Task Inv305_the_document_of_a_revoked_key_is_not_a_source()
    {
        var now = _host.Clock.GetUtcNow();
        var (first, a) = await BackupUploadSteps.CreateKeyAsync(_host, "K3-HV01");
        var (_, b) = await BackupUploadSteps.CreateKeyAsync(_host, "K3-HV02");
        await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, now, "hv01-job"), "BackupUpload " + a);
        await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, now, "hv02-job"), "BackupUpload " + b);
        Assert.Equal(2, (await BackupUploadSteps.EvidenceAsync(_host))!["workloads"]!.AsArray().Count);
        await _host.Admin.PostAsync($"/api/v1/organizations/{_host.Org}/backup-upload-keys/{first}/revoke", new { });
        var evidence = await BackupUploadSteps.EvidenceAsync(_host);
        Assert.Equal(["veeam-vbr:k3-hv01:hv02-job"], evidence!["workloads"]!.AsArray().Select(w => w!["id"]!.GetValue<string>()));
        Assert.Equal(2L, await BackupUploadSteps.CountAsync(_host, "select count(*) from backup_evidence_upload"));
    }
}

[Enforcement("evaluator")]
public sealed class BackupUploadEvaluatorInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private static RuleOutcome Evaluate(JsonObject evidence, DateTimeOffset now, string declaredId)
    {
        using var parameters = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            maxSnapshotAgeHours = 24, expectedWorkloadIds = new[] { declaredId }, maxBackupAgeHours = 48, minimumRetentionDays = 30,
            requireImmutable = false, declaredWorkloads = Array.Empty<object>(),
        }));
        var input = new RuleInput("SYS-005", "org", "collected", JsonSerializer.SerializeToElement(evidence), null, now);
        return AssuranceRules.Evaluate(input, parameters.RootElement);
    }

    [Fact]
    [Invariant("INV-306")]
    public async Task Inv306_declared_retention_fills_only_empty_values_and_its_absence_is_unknown()
    {
        var now = _host.Clock.GetUtcNow();
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, now), "BackupUpload " + secret);
        const string id = "veeam-vbr:k3-hv01:daily-vms";
        var plain = await BackupUploadSteps.EvidenceAsync(_host);
        Assert.Equal(("unknown", "partial_data"), (Evaluate(plain!, now, id).Result, Evaluate(plain!, now, id).ReasonCode));
        using var declared = JsonDocument.Parse($$"""[{"id":"{{id}}","retentionDays":60,"immutable":true}]""");
        var filled = await BackupUploadSteps.EvidenceAsync(_host, declared.RootElement);
        Assert.Equal(60, filled!["workloads"]![0]!["retentionDays"]!.GetValue<int>());
        Assert.Equal("pass", Evaluate(filled, now, id).Result);

        // A value the source reports is kept: the declaration does not override it.
        await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, now.AddMinutes(1), retention: 7), "BackupUpload " + secret);
        var reported = await BackupUploadSteps.EvidenceAsync(_host, declared.RootElement);
        Assert.Equal(7, reported!["workloads"]![0]!["retentionDays"]!.GetValue<int>());
        Assert.Equal("fail", Evaluate(reported, now.AddMinutes(1), id).Result);
    }
}

[Enforcement("db_rls")]
public sealed class BackupUploadDatabaseInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-307")]
    public async Task Inv307_uploads_are_isolated_exported_and_deleted_with_the_organization()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var host = await AgentHost.StartAsync(postgres);
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        Assert.Equal(HttpStatusCode.NoContent,
            (await BackupUploadSteps.UploadAsync(host, BackupUploadSteps.Document(host.Org, host.Clock.GetUtcNow()), "BackupUpload " + secret)).Status);
        var created = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = AgentHost.Oslo, reportLanguage = "nb" }, "Organization");
        var other = Guid.Parse(created.Body.GetProperty("id").GetString()!);
        await using (var foreign = await host.Scopes.OrganizationAsync(other, ct))
        {
            await using var read = new NpgsqlCommand("select count(*) from backup_evidence_upload", foreign.Connection, foreign.Transaction);
            Assert.Equal(0L, (long)(await read.ExecuteScalarAsync(ct))!);
            await using var write = new NpgsqlCommand(
                "update backup_upload_key set revoked_at = now() where organization_id = @org", foreign.Connection, foreign.Transaction);
            write.Parameters.AddWithValue("org", host.Org);
            Assert.Equal(0, await write.ExecuteNonQueryAsync(ct));
        }
        await using var own = await host.Scopes.OrganizationAsync(host.Org, ct);
        var exported = new Dictionary<string, int>();
        await BackupUploads.ExportAsync(own, (table, _, count) => { exported[table] = count; return Task.CompletedTask; }, ct);
        Assert.Equal((1, 1), (exported["backup_upload_key"], exported["backup_evidence_upload"]));
        await BackupUploads.DeleteOrganizationDataAsync(own, ct);
        await using var count = new NpgsqlCommand("select (select count(*) from backup_upload_key) + (select count(*) from backup_evidence_upload)",
            own.Connection, own.Transaction);
        Assert.Equal(0L, (long)(await count.ExecuteScalarAsync(ct))!);
    }
}

/// <summary>Upload → assurance cycle → SYS-005 for an organization that has no backup file configured.</summary>
public sealed class BackupUploadWorkerFlowTests(PostgresFixture postgres)
{
    [Fact]
    public async Task An_uploaded_job_with_declared_retention_passes_and_a_revoked_key_leaves_no_source()
    {
        var ct = BackupUploadSteps.Ct;
        await using var host = await AgentHost.StartAsync(postgres);
        const string id = "veeam-vbr:k3-hv01:daily-vms";
        var revision = await host.NewPolicyAsync(policy =>
        {
            var check = policy["checks"]!["SYS-005"]!;
            check["assessmentMode"] = "assessed";
            check["parameters"]!["expectedWorkloadIds"] = new JsonArray(id);
            check["parameters"]!["declaredWorkloads"] = new JsonArray(new JsonObject { ["id"] = id, ["retentionDays"] = 60, ["immutable"] = true });
        });
        Assert.True(revision.Status == HttpStatusCode.Created, revision.Body.ToString());
        var (keyId, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        Assert.Equal(HttpStatusCode.NoContent,
            (await BackupUploadSteps.UploadAsync(host, BackupUploadSteps.Document(host.Org, host.Clock.GetUtcNow()), "BackupUpload " + secret)).Status);
        var worker = new OrganizationAssuranceWorker(host.Scopes, new AssuranceOptions { Enabled = true }, new ContractSchemas(), host.Clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OrganizationAssuranceWorker>.Instance);
        await worker.RunOnceAsync(ct);
        Assert.Equal("pass", (await host.AssessmentsAsync("SYS-005", "current"))[0].Result);
        // The weekly snapshot (v8) carries the job with the same judgment and only its product, server and name.
        await using (var db = await host.Scopes.OrganizationAsync(host.Org, ct))
        {
            var organization = await db.Db.Organizations.SingleAsync(ct);
            var end = host.Clock.GetUtcNow().AddMinutes(1);
            var snapshot = await ReportBuilder.BuildAsync(db, organization, new()
            {
                Id = Guid.NewGuid(), OrganizationId = host.Org, Kind = "weekly", Timezone = organization.Timezone,
                Language = "nn", PeriodStart = end.AddDays(-7), PeriodEnd = end,
            }, end, ct);
            var job = Assert.Single(snapshot.Backups!.Jobs);
            Assert.Equal(("Veeam B&R", "K3-HV01", "daily-vms", "ok", (int?)60), (job.Product, job.Server, job.Job, job.State, job.RetentionDays));
            Assert.True(snapshot.Backups.Fresh);
            Assert.Contains("1 av 1 jobbar i orden", ReportHtml.Render(snapshot), StringComparison.Ordinal);
        }

        await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/backup-upload-keys/{keyId}/revoke", new { });
        host.Clock.Set(host.Clock.GetUtcNow().AddMinutes(1));
        await worker.RunOnceAsync(ct);
        // Without an active key there is no source: the new observation is unavailable (the last fresh result keeps its
        // freshness window, as for every source).
        var latest = await host.ReadAsync(scope => scope.Db.Observations.AsNoTracking().Where(o => o.CheckId == "SYS-005")
            .OrderByDescending(o => o.ReceivedAt).ThenByDescending(o => o.Id).FirstAsync(ct));
        Assert.Equal(("unavailable", "partial_data"), (latest.CollectionStatus, latest.ReasonCode));
        var keys = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/backup-upload-keys", "BackupUploadKeySummaryPage");
        var row = keys.Body.GetProperty("items")[0];
        Assert.Equal((1, true), (row.GetProperty("workloads").GetInt32(), row.GetProperty("revokedAt").ValueKind == JsonValueKind.String));
    }
}

[Enforcement("portal_api")]
public sealed class BackupRestoreTestPortalInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-308")]
    public async Task Inv308_a_restore_test_in_the_future_is_not_recorded()
    {
        var path = $"/api/v1/organizations/{_host.Org}/backup-restore-tests";
        var future = await _host.Admin.PostAsync(path, new { workloadIds = new[] { "veeam-vbr:k3-hv01:daily-vms" },
            testedAt = BackupUploadSteps.Utc(_host.Clock.GetUtcNow().AddDays(1)), result = "success", note = (string?)null });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed),
            (future.Status, future.Body.GetProperty("code").GetString()));
        Assert.Equal(0L, await BackupUploadSteps.CountAsync(_host, "select count(*) from backup_restore_test"));
        var past = await _host.Admin.PostAsync(path, new { workloadIds = new[] { "veeam-vbr:k3-hv01:daily-vms" },
            testedAt = BackupUploadSteps.Utc(_host.Clock.GetUtcNow().AddDays(-1)), result = "success", note = "Fil frå FILSERVER lagt tilbake" }, "BackupRestoreTest");
        Assert.Equal(HttpStatusCode.Created, past.Status);
        Assert.Single(await _host.AuditAsync("backup_restore_test.create"));
    }
}

[Enforcement("evaluator")]
public sealed class BackupRestoreTestEvaluatorInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-309")]
    public async Task Inv309_a_newer_failed_restore_test_overrides_an_older_success()
    {
        const string id = "veeam-vbr:k3-hv01:daily-vms";
        var now = _host.Clock.GetUtcNow();
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(_host);
        await BackupUploadSteps.UploadAsync(_host, BackupUploadSteps.Document(_host.Org, now), "BackupUpload " + secret);
        var path = $"/api/v1/organizations/{_host.Org}/backup-restore-tests";
        foreach (var (days, result) in new[] { (-30, "success"), (-20, "failed") })
        {
            Assert.Equal(HttpStatusCode.Created, (await _host.Admin.PostAsync(path, new { workloadIds = new[] { id },
                testedAt = BackupUploadSteps.Utc(now.AddDays(days)), result, note = (string?)null }, "BackupRestoreTest")).Status);
        }
        var evidence = await BackupUploadSteps.EvidenceAsync(_host);
        Assert.Equal("failed", evidence!["workloads"]![0]!["lastRestoreTestResult"]!.GetValue<string>());
        using var parameters = JsonDocument.Parse($$"""{"maxSnapshotAgeHours":24,"expectedWorkloadIds":["{{id}}"],"maxRestoreTestAgeDays":190}""");
        var outcome = AssuranceRules.Evaluate(new RuleInput("SYS-006", "org", "collected", JsonSerializer.SerializeToElement(evidence), null, now),
            parameters.RootElement);
        Assert.Equal("fail", outcome.Result);
        var list = await _host.Admin.GetAsync($"/api/v1/organizations/{_host.Org}/backup-workloads", "BackupWorkloadList");
        Assert.Equal("failed", list.Body.GetProperty("items")[0].GetProperty("lastRestoreTestResult").GetString());
    }
}
