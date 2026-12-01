using System.Net;
using System.Text.Json.Nodes;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Synthetic company pilot: informational facts survive failed, partial and interrupted Graph runs.</summary>
public sealed class PilotCollectionResilienceTests(PostgresFixture postgres) : IAsyncLifetime
{
    private ApiFactory _factory = null!;
    private StaffClient _admin = null!;
    private Guid _org;
    private FakeTenant _tenant = null!;
    private Guid[] _originalObservations = [];
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private DbScopes Scopes => _factory.Services.GetRequiredService<DbScopes>();

    public async ValueTask InitializeAsync()
    {
        _factory = await ApiFactory.CreateAsync(postgres);
        // The pilot starts on the Wednesday of 2026-W43 whatever the real date: weeks that ended before the organization
        // was created get no report (02 «Фоновые задания»), so on the following Monday exactly this week is due.
        _factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 21, 9);
        _admin = await StaffClient.SignInAsync(_factory, "Admin");
        _tenant = _factory.Graph.AddTenant();
        _tenant.AddUser("pilot-admin", methods: "fido2");
        _tenant.AddUser("pilot-user");
        _tenant.AddUser("pilot-third", methods: "microsoftAuthenticator");
        var created = await _admin.PostAsync("/api/v1/organizations",
            new { name = "Synthetic informational pilot", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        _org = Guid.Parse(created.Body.GetProperty("id").GetString()!);
        var policies = $"/api/v1/organizations/{_org}/policy-revisions";
        var current = await _admin.GetAsync(policies, "PolicyRevisionPage");
        var configuration = JsonNode.Parse(current.Body.GetProperty("items")[0].GetProperty("configuration").GetRawText())!;
        configuration["activeCheckIds"] = new JsonArray("M365-001", "M365-002", "M365-003", "M365-004", "M365-005", "M365-006", "WIN-011");
        for (var n = 1; n <= 6; n++) configuration["checks"]![$"M365-{n:000}"]!["assessmentMode"] = "informational";
        var revision = await _admin.PostAsync(policies, new { configuration }, "PolicyRevision", ifMatch: "\"1\"");
        Assert.Equal(HttpStatusCode.Created, revision.Status);
        await _admin.PostAsync($"/api/v1/organizations/{_org}/m365-connection/consent", new { tenantHint = _tenant.TenantId.ToString() });
        var verified = await _admin.PostAsync($"/api/v1/organizations/{_org}/m365-connection/verify", new { }, "TenantConnection");
        Assert.Equal(HttpStatusCode.OK, verified.Status);
        await DrainAsync();
        await using var scope = await Scopes.OrganizationAsync(_org, Ct);
        _originalObservations = await scope.Db.Observations.AsNoTracking().Select(o => o.Id).ToArrayAsync(Ct);
        Assert.NotEmpty(_originalObservations);
    }

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    private async Task DrainAsync()
    {
        var runner = _factory.Services.GetRequiredService<JobRunner>();
        for (var count = 0; await runner.RunOnceAsync(Ct); count++) Assert.True(count < 30);
    }

    private async Task<Guid> QueueAsync()
    {
        var answer = await _admin.PostAsync($"/api/v1/organizations/{_org}/collection-runs",
            new { idempotencyKey = Guid.NewGuid() }, "CollectionRun");
        Assert.Equal(HttpStatusCode.Accepted, answer.Status);
        return Guid.Parse(answer.Body.GetProperty("id").GetString()!);
    }

    private async Task AssertPreservedAsync()
    {
        await using var scope = await Scopes.OrganizationAsync(_org, Ct);
        Assert.Equal(_originalObservations.Length,
            await scope.Db.Observations.CountAsync(o => _originalObservations.Contains(o.Id), Ct));
        Assert.Equal(3, await scope.Db.Subjects.CountAsync(s => s.Type == "user" && s.RetiredAt == null, Ct));
        Assert.Empty(await scope.Db.Findings.ToListAsync(Ct));
        Assert.All(await scope.Db.Assessments.AsNoTracking().Where(a => a.CheckId.StartsWith("M365-")).ToListAsync(Ct), a =>
        {
            Assert.Equal("informational", a.AssessmentMode);
            Assert.Null(a.Result);
            Assert.Null(a.Severity);
        });
        var observations = await scope.Db.Observations.AsNoTracking().Where(o => o.Source == "graph").ToListAsync(Ct);
        Assert.All(observations.GroupBy(o => (o.CollectionRunId, o.SubjectId, o.CheckId)), group => Assert.Single(group));
    }

    [Theory]
    [InlineData("consent_missing")]
    [InlineData("credential_error")]
    [InlineData("temporary_error")]
    public async Task Token_or_network_failure_preserves_history_and_next_run_recovers(string failure)
    {
        if (failure == "temporary_error") _factory.Graph.OnRequest = _ => throw new HttpRequestException("synthetic network outage");
        else _tenant.TokenFailureCode = failure;
        var failedId = await QueueAsync();
        await DrainAsync();
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
        {
            var failed = await scope.Db.CollectionRuns.SingleAsync(r => r.Id == failedId, Ct);
            Assert.Equal("failed", failed.State);
            Assert.Equal(failure, failed.FailureCode);
            Assert.Equal(_originalObservations.Length, await scope.Db.Observations.CountAsync(Ct));
        }
        await AssertPreservedAsync();
        _tenant.TokenFailureCode = null;
        _factory.Graph.OnRequest = null;
        var recoveredId = await QueueAsync();
        await DrainAsync();
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
        {
            var recovered = await scope.Db.CollectionRuns.SingleAsync(r => r.Id == recoveredId, Ct);
            Assert.Equal("completed", recovered.State);
            Assert.True(recovered.UsersComplete);
        }
        await AssertPreservedAsync();
    }

    [Fact]
    public async Task Incomplete_users_page_never_retires_missing_users_and_full_run_recovers()
    {
        _tenant.UsersPageSize = 1;
        _tenant.UsersNextLink = "https://untrusted.invalid/v1.0/users?$skip=1";
        var partialId = await QueueAsync();
        await DrainAsync();
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
        {
            var partial = await scope.Db.CollectionRuns.SingleAsync(r => r.Id == partialId, Ct);
            Assert.Equal("partial", partial.State);
            Assert.False(partial.UsersComplete);
        }
        await AssertPreservedAsync();
        _tenant.UsersNextLink = null;
        var fullId = await QueueAsync();
        await DrainAsync();
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
            Assert.True((await scope.Db.CollectionRuns.SingleAsync(r => r.Id == fullId, Ct)).UsersComplete);
        await AssertPreservedAsync();
    }

    [Fact]
    public async Task Worker_interruption_reclaims_same_run_without_partial_commit_or_duplicate_observations()
    {
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _factory.Graph.OnRequest = async _ =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, shutdown.Token);
        };
        var id = await QueueAsync();
        var first = _factory.Services.GetRequiredService<JobRunner>().RunOnceAsync(shutdown.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(15), Ct);
        await shutdown.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
        {
            Assert.Equal("running", (await scope.Db.CollectionRuns.SingleAsync(r => r.Id == id, Ct)).State);
            Assert.Equal(_originalObservations.Length, await scope.Db.Observations.CountAsync(Ct));
        }
        _factory.Graph.OnRequest = null;
        _factory.Clock.Set(_factory.Clock.GetUtcNow()+JobRunner.Lease+TimeSpan.FromSeconds(1));
        using var restarted = new JobRunner(Scopes, _factory.Services.GetServices<IJobHandler>(), _factory.Clock,
            NullLogger<JobRunner>.Instance, new JobExecutionOptions { CollectionConcurrency = 1, MaintenanceConcurrency = 1 });
        Assert.True(await restarted.RunOnceAsync(Ct));
        await using (var scope = await Scopes.OrganizationAsync(_org, Ct))
        {
            Assert.Equal("completed", (await scope.Db.CollectionRuns.SingleAsync(r => r.Id == id, Ct)).State);
            Assert.Equal(2, await scope.Db.CollectionRuns.CountAsync(Ct));
        }
        await AssertPreservedAsync();
    }

    [Fact]
    public async Task Monday_scheduler_deduplicates_jobs_and_generates_informational_report_across_DST()
    {
        _factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 26, 6, 5);
        var scheduler = _factory.Services.GetRequiredService<Scheduler>();
        await scheduler.RunOnceAsync(Ct);
        await scheduler.RunOnceAsync(Ct);
        _factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 26, 6, 40);
        await DrainAsync();
        await using var scope = await Scopes.OrganizationAsync(_org, Ct);
        var report = Assert.Single(await scope.Db.Reports.AsNoTracking().ToListAsync(Ct));
        Assert.Equal("ready", report.State);
        Assert.Equal(DateTimeOffset.Parse("2026-10-18T22:00:00Z"), report.PeriodStart);
        Assert.Equal(DateTimeOffset.Parse("2026-10-25T23:00:00Z"), report.PeriodEnd);
        Assert.Equal(169, (report.PeriodEnd-report.PeriodStart).TotalHours);
        var snapshot = JsonDocument.Parse(report.Snapshot!).RootElement;
        Assert.True(snapshot.GetProperty("m365AssessmentDisabled").GetBoolean());
        Assert.NotEmpty(snapshot.GetProperty("informationalChecks").EnumerateArray());
        Assert.All(await scope.Db.CollectionRuns.AsNoTracking().Where(r => r.Trigger == "scheduled").ToListAsync(Ct),
            run => Assert.Equal("completed", run.State));
        Assert.Single(await scope.Db.CollectionRuns.AsNoTracking().Where(r => r.Trigger == "scheduled").ToListAsync(Ct));
        await AssertPreservedAsync();
    }
}
