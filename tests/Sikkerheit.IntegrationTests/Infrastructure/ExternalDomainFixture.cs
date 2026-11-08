using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

public sealed record ExternalDomainState(Subject Subject, Dictionary<string, Sikkerheit.Host.Data.Assessment> Assessments,
    List<Finding> Findings, int Observations);

public sealed class ExternalDomainFixture : IAsyncDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    public required ExternalApiFixture Api { get; init; }
    public required FakeExternalDns Runner { get; init; }
    public DbScopes Scopes => Api.Factory.Services.GetRequiredService<DbScopes>();
    public DateTimeOffset Now => Api.Factory.Clock.GetUtcNow();
    public static async Task<ExternalDomainFixture> CreateAsync(PostgresFixture postgres)
    {
        var runner = new FakeExternalDns(); var api = await ExternalApiFixture.CreateAsync(postgres, runner.Configure, true);
        api.Factory.Clock.Freeze(api.Factory.Clock.GetUtcNow());
        var result = new ExternalDomainFixture { Api = api, Runner = runner };
        await result.PolicyAsync(); await result.DrainAsync();
        return result;
    }
    public async Task PolicyAsync(bool active = true, bool informational = false)
    {
        await using var db = await Scopes.OrganizationAsync(Api.Org, Ct);
        var previous = (await Policies.CurrentAsync(db, Ct))!;
        var config = JsonNode.Parse(previous.Configuration)!.AsObject();
        var selected = config["activeCheckIds"]!.AsArray();
        foreach (var id in DomainAssessment.SourceChecks.Keys)
        {
            var old = selected.FirstOrDefault(row => row!.GetValue<string>() == id);
            if (active && old is null) selected.Add(id);
            if (!active && old is not null) selected.Remove(old);
            config["checks"]![id]!["assessmentMode"] = informational ? "informational" : "assessed";
        }
        var admin = await StaffClient.SignInAsync(Api.Factory, "Admin");
        var response = await admin.PostAsync(Api.OrganizationPath + "/policy-revisions", new { configuration = TestPolicy.WithReasons(config) },
            "PolicyRevision", ifMatch: "\"" + previous.Version + "\"");
        Assert.Equal(HttpStatusCode.Created, response.Status);
    }
    public void Advance(TimeSpan? amount = null) => Api.Factory.Clock.Freeze(Now + (amount ?? TimeSpan.FromSeconds(1)));
    public async Task<Guid> QueueAsync(Guid? scopeId = null)
    {
        Advance(); var run = Guid.CreateVersion7();
        var response = await Api.Technician.PostAsync(Api.Path + "/managed-runs", new { id = run, scopeId = scopeId ?? Api.Scope, scopeRevision = 1 }, "ExternalRun");
        Assert.Equal(HttpStatusCode.Created, response.Status); return run;
    }
    public async Task<Guid> RunAsync(Guid? scopeId = null)
    { var id = await QueueAsync(scopeId); await DrainAsync(); return id; }
    public async Task DrainAsync()
    {
        var runner = Api.Factory.Services.GetRequiredService<JobRunner>();
        for (var i = 0; i < 12; i++) if (!await runner.RunOnceAsync(Ct)) return;
        throw new InvalidOperationException("Synthetic queue did not drain");
    }
    public async Task<Guid> NewScopeAsync()
    {
        var response = await Api.Admin.PostAsync(Api.Path + "/scopes", new
        {
            idempotencyKey = Guid.NewGuid(), assetId = Api.Asset, assetRevision = 1, profileId = Api.Profile,
            profileRevision = 1, authorizedFrom = UtcTimeConverter.Format(Now), expiresAt = UtcTimeConverter.Format(Now.AddDays(1)), authorityReference = "new-synthetic-authorization",
        }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, response.Status); return response.Body.GetProperty("id").GetGuid();
    }
    public async Task<ExternalDomainState> StateAsync()
    {
        await using var db = await Scopes.OrganizationAsync(Api.Org, Ct);
        var subject = await db.Db.Subjects.SingleAsync(s => s.OrganizationId == Api.Org && s.Type == "domain", Ct);
        var rows = await db.Db.Assessments.Where(a => a.OrganizationId == Api.Org && a.SubjectId == subject.Id)
            .OrderByDescending(a => a.EvaluatedAt).ThenByDescending(a => a.Id).ToListAsync(Ct);
        var latest = rows.GroupBy(a => a.CheckId).ToDictionary(g => g.Key, g => g.First());
        var findings = await db.Db.Findings.Where(f => f.OrganizationId == Api.Org && f.SubjectId == subject.Id).ToListAsync(Ct);
        return new(subject, latest, findings, await db.Db.Observations.CountAsync(o => o.OrganizationId == Api.Org && o.SubjectId == subject.Id, Ct));
    }
    public void BroadSpf(bool incomplete = false) => Runner.SpfFacts = JsonSerializer.SerializeToElement(new
    {
        recordPresent = true, valid = true, lookupCount = 1, allAction = "fail",
        authorization = new { complete = !incomplete, ipv4PassPrefixMinimum = 0, ipv6PassPrefixMinimum = (int?)null },
    });
    public ValueTask DisposeAsync() => Api.DisposeAsync();
}
