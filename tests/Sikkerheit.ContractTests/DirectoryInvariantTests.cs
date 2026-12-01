using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Shared steps of the Active Directory records (05 «Данные каталога AD»).</summary>
internal static class DirectorySteps
{
    public static readonly Guid Admin = Guid.Parse("aaaaaaaa-0000-4000-8000-000000000001");

    public static string Document(Guid org, DateTimeOffset observed, bool complete = true, string domain = "kontor.local") =>
        JsonSerializer.Serialize(new
        {
            schemaVersion = "directory-evidence-v1", organizationId = org, domain, observedAt = BackupUploadSteps.Utc(observed), complete,
            users = new object[]
            {
                new { id = Admin, name = "adm.kari", enabled = true, lastLogonAt = BackupUploadSteps.Utc(observed.AddDays(-2)),
                      createdAt = BackupUploadSteps.Utc(observed.AddYears(-3)), privileged = true, passwordNeverExpires = (bool?)true },
                new { id = Guid.Parse("aaaaaaaa-0000-4000-8000-000000000002"), name = "ola.gammel", enabled = true,
                      lastLogonAt = BackupUploadSteps.Utc(observed.AddDays(-200)), createdAt = BackupUploadSteps.Utc(observed.AddYears(-4)),
                      privileged = false, passwordNeverExpires = (bool?)false },
                new { id = Guid.Parse("aaaaaaaa-0000-4000-8000-000000000003"), name = "ny.tilsett", enabled = true,
                      lastLogonAt = (string?)null, createdAt = BackupUploadSteps.Utc(observed.AddDays(-10)), privileged = false,
                      passwordNeverExpires = (bool?)null },
            },
            computers = new object[]
            {
                new { id = Guid.Parse("bbbbbbbb-0000-4000-8000-000000000001"), name = "K3-PC17", enabled = true,
                      lastLogonAt = BackupUploadSteps.Utc(observed.AddDays(-400)), createdAt = BackupUploadSteps.Utc(observed.AddYears(-6)),
                      operatingSystem = "Windows 7 Professional" },
            },
        });

    public static Task<FakeAgent.Reply> UploadAsync(AgentHost host, string body, string secret) =>
        host.NewAgent().SendAsync("/api/v1/agent/directory-evidence", body, null, request =>
            request.Headers.TryAddWithoutValidation("Authorization", "BackupUpload " + secret));

    public static JsonElement Policy(int inactiveDays = 90, int maxStale = 0, bool computers = true) => JsonSerializer.SerializeToElement(new
        { maxSnapshotAgeHours = 48, inactiveDays, includeComputers = computers, maxStaleAccounts = maxStale });
}

[Enforcement("agent_api")]
public sealed class DirectoryUploadApiInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-320")]
    public async Task Inv320_a_document_of_another_organization_is_refused()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        var reply = await DirectorySteps.UploadAsync(host, DirectorySteps.Document(Guid.NewGuid(), host.Clock.GetUtcNow()), secret);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "validation_failed"), (reply.Status, reply.Body.GetProperty("code").GetString()));
        Assert.Equal(0L, await BackupUploadSteps.CountAsync(host, "select count(*) from directory_evidence_upload"));
        // The key of the organization with its own document is accepted.
        Assert.Equal(HttpStatusCode.NoContent,
            (await DirectorySteps.UploadAsync(host, DirectorySteps.Document(host.Org, host.Clock.GetUtcNow()), secret)).Status);
    }
}

[Enforcement("evaluator")]
public sealed class DirectoryEvaluatorInvariantTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-04T08:00:00Z");

    private static JsonElement Evidence(bool complete, params object[] accounts) => JsonSerializer.SerializeToElement(new
        { observedAt = "2026-11-04T06:00:00Z", complete, domains = 1, accounts });

    private static RuleOutcome Evaluate(string checkId, JsonElement evidence, JsonElement parameters) =>
        AssuranceRules.Evaluate(new RuleInput(checkId, "org", "collected", evidence, null, Now), parameters);

    [Fact]
    [Invariant("INV-321")]
    public void Inv321_a_partial_directory_document_is_unknown_not_pass()
    {
        var evidence = Evidence(false, new { kind = "user", enabled = true, lastLogonAt = "2026-11-01T08:00:00Z", createdAt = (string?)null, privileged = false });
        var stale = Evaluate("SYS-011", evidence, DirectorySteps.Policy());
        var admins = Evaluate("SYS-012", evidence, JsonSerializer.SerializeToElement(new { maxSnapshotAgeHours = 48, maxDomainAdmins = 4 }));
        Assert.Equal(("unknown", "partial_data"), (stale.Result, stale.ReasonCode));
        Assert.Equal(("unknown", "partial_data"), (admins.Result, admins.ReasonCode));
        // An old document is not fresh: unknown as well.
        var old = AssuranceRules.Evaluate(new RuleInput("SYS-011", "org", "collected",
            Evidence(true, new { kind = "user", enabled = true, lastLogonAt = "2026-11-01T08:00:00Z", createdAt = (string?)null, privileged = false }),
            null, Now.AddDays(5)), DirectorySteps.Policy());
        Assert.Equal("unknown", old.Result);
    }

    [Fact]
    [Invariant("INV-322")]
    public void Inv322_a_new_account_without_a_sign_in_is_not_stale()
    {
        var fresh = Evidence(true,
            new { kind = "user", enabled = true, lastLogonAt = (string?)null, createdAt = "2026-10-25T08:00:00Z", privileged = false },
            new { kind = "user", enabled = false, lastLogonAt = "2025-01-01T08:00:00Z", createdAt = "2020-01-01T08:00:00Z", privileged = false });
        Assert.Equal("pass", Evaluate("SYS-011", fresh, DirectorySteps.Policy()).Result);
        // Without a creation date and without a sign-in the account is stale.
        var unknownAge = Evidence(true, new { kind = "user", enabled = true, lastLogonAt = (string?)null, createdAt = (string?)null, privileged = false });
        var outcome = Evaluate("SYS-011", unknownAge, DirectorySteps.Policy());
        Assert.Equal(("fail", "1"), (outcome.Result, outcome.Arguments!["count"]));
    }
}

[Enforcement("portal_api")]
public sealed class DirectoryPortalInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-323")]
    public async Task Inv323_a_reader_does_not_see_directory_names()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        await DirectorySteps.UploadAsync(host, DirectorySteps.Document(host.Org, host.Clock.GetUtcNow()), secret);
        var reader = await StaffClient.SignInAsync(host.Factory, "Reader");
        var refused = await reader.GetAsync($"/api/v1/organizations/{host.Org}/directory-accounts");
        Assert.Equal((HttpStatusCode.Forbidden, "forbidden"), (refused.Status, refused.Body.GetProperty("code").GetString()));
        Assert.DoesNotContain("ola.gammel", refused.Body.ToString(), StringComparison.Ordinal);
        var technician = await StaffClient.SignInAsync(host.Factory, "Technician");
        var list = await technician.GetAsync($"/api/v1/organizations/{host.Org}/directory-accounts", "DirectoryAccountList");
        Assert.Equal(HttpStatusCode.OK, list.Status);
        var items = list.Body.GetProperty("items").EnumerateArray().ToArray();
        Assert.Equal(4, items.Length);
        Assert.Equal(["K3-PC17", "ola.gammel"], items.Where(i => i.GetProperty("stale").GetBoolean()).Select(i => i.GetProperty("name").GetString()!)
            .OrderBy(n => n, StringComparer.Ordinal));
        Assert.Equal(1L, await BackupUploadSteps.CountAsync(host,
            "select count(*) from audit_event where action = 'directory_accounts.read'"));
    }
}

[Enforcement("worker")]
public sealed class DirectoryWorkerInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-324")]
    public async Task Inv324_assessment_evidence_has_no_names_or_identifiers()
    {
        var ct = AgentHost.Ct;
        await using var host = await AgentHost.StartAsync(postgres);
        var policy = await host.NewPolicyAsync(p =>
        {
            p["checks"]!["SYS-011"]!["assessmentMode"] = "assessed";
            p["checks"]!["SYS-012"]!["assessmentMode"] = "assessed";
        });
        Assert.True(policy.Status == HttpStatusCode.Created, policy.Body.ToString());
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        Assert.Equal(HttpStatusCode.NoContent,
            (await DirectorySteps.UploadAsync(host, DirectorySteps.Document(host.Org, host.Clock.GetUtcNow()), secret)).Status);
        var worker = new OrganizationAssuranceWorker(host.Scopes, new AssuranceOptions { Enabled = true }, new ContractSchemas(), host.Clock,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<OrganizationAssuranceWorker>.Instance);
        await worker.RunOnceAsync(ct);
        var stale = Assert.Single(await host.AssessmentsAsync("SYS-011", "current"));
        Assert.Equal("fail", stale.Result);
        Assert.Contains("\"count\":\"2\"", stale.BasisSnapshot.Replace(" ", "", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Equal("pass", Assert.Single(await host.AssessmentsAsync("SYS-012", "current")).Result);
        var evidence = await host.ReadAsync(async scope =>
        {
            await using var read = new NpgsqlCommand(
                "select string_agg(evidence::text, ' ') from observation where check_id in ('SYS-011', 'SYS-012')", scope.Connection, scope.Transaction);
            return (string)(await read.ExecuteScalarAsync(ct))!;
        });
        foreach (var secretValue in new[] { "adm.kari", "ola.gammel", "K3-PC17", "kontor.local", DirectorySteps.Admin.ToString(), "Windows 7" })
            Assert.DoesNotContain(secretValue, evidence, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"privileged\": true", evidence, StringComparison.Ordinal);
    }
}

[Enforcement("db_rls")]
public sealed class DirectoryDatabaseInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-325")]
    public async Task Inv325_directory_documents_are_isolated_exported_and_deleted_with_the_organization()
    {
        var ct = AgentHost.Ct;
        await using var host = await AgentHost.StartAsync(postgres);
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        Assert.Equal(HttpStatusCode.NoContent,
            (await DirectorySteps.UploadAsync(host, DirectorySteps.Document(host.Org, host.Clock.GetUtcNow()), secret)).Status);
        var created = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = AgentHost.Oslo, reportLanguage = "nb" }, "Organization");
        var other = Guid.Parse(created.Body.GetProperty("id").GetString()!);
        await using (var foreign = await host.Scopes.OrganizationAsync(other, ct))
        {
            await using var read = new NpgsqlCommand("select count(*) from directory_evidence_upload", foreign.Connection, foreign.Transaction);
            Assert.Equal(0L, (long)(await read.ExecuteScalarAsync(ct))!);
        }
        await using var own = await host.Scopes.OrganizationAsync(host.Org, ct);
        var exported = new Dictionary<string, int>();
        await BackupUploads.ExportAsync(own, (table, _, count) => { exported[table] = count; return Task.CompletedTask; }, ct);
        Assert.Equal(1, exported["directory_evidence_upload"]);
        await BackupUploads.DeleteOrganizationDataAsync(own, ct);
        await using var count = new NpgsqlCommand("select count(*) from directory_evidence_upload", own.Connection, own.Transaction);
        Assert.Equal(0L, (long)(await count.ExecuteScalarAsync(ct))!);
    }
}

/// <summary>Directory counts reach the revision: counted for a draft, kept with the final revision when the source changes.</summary>
public sealed class DirectoryRevisionTests(PostgresFixture postgres)
{
    [Fact]
    public async Task A_final_revision_keeps_the_directory_counts_it_had()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var now = host.Clock.GetUtcNow();
        var (_, secret) = await BackupUploadSteps.CreateKeyAsync(host);
        Assert.Equal(HttpStatusCode.NoContent, (await DirectorySteps.UploadAsync(host, DirectorySteps.Document(host.Org, now), secret)).Status);
        var draft = await RevisionSteps.CreateAsync(host, now.AddDays(-180), now.AddMinutes(-1));
        Assert.True(draft.TryGetProperty("directory", out var directory), draft.ToString());
        Assert.Equal((3, 1, 1, 1, 1, 90), (directory.GetProperty("users").GetInt32(), directory.GetProperty("staleUsers").GetInt32(),
            directory.GetProperty("computers").GetInt32(), directory.GetProperty("staleComputers").GetInt32(),
            directory.GetProperty("admins").GetInt32(), directory.GetProperty("inactiveDays").GetInt32()));
        Assert.Equal(JsonValueKind.Null, draft.GetProperty("backups").ValueKind);
        var final = await RevisionSteps.FinalizeAsync(host, draft);
        // A new document without the stale accounts does not change the completed revision.
        Assert.Equal(HttpStatusCode.NoContent, (await DirectorySteps.UploadAsync(host, JsonSerializer.Serialize(new
        {
            schemaVersion = "directory-evidence-v1", organizationId = host.Org, domain = "kontor.local",
            observedAt = BackupUploadSteps.Utc(now), complete = true, users = Array.Empty<object>(), computers = Array.Empty<object>(),
        }), secret)).Status);
        Assert.Equal(0L, await BackupUploadSteps.CountAsync(host,
            "select count(*) from directory_evidence_upload where jsonb_array_length(document->'users') > 0"));
        var read = await host.Admin.GetAsync(RevisionSteps.Path(host, final.GetProperty("id").GetGuid()), "Revision");
        Assert.True(read.Status == HttpStatusCode.OK, read.Body.ToString());
        Assert.Equal(3, read.Body.GetProperty("directory").GetProperty("users").GetInt32());
    }
}
