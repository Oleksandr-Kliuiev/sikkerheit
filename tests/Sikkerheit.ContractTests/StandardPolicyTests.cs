using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>The standard policy (owner decision 2026-11-30): every check is collected and assessed the same way for every client.</summary>
internal static class StandardPolicyHost
{
    public static Task<ContractHost> StartAsync(PostgresFixture postgres) =>
        ContractHost.StartAsync(postgres, f => f.Settings["Policy:Standard"] = "true");

    public static void AssertStandard(JsonObject configuration, Guid? tenant)
    {
        var active = configuration["activeCheckIds"]!.AsArray().Select(n => n!.GetValue<string>()).ToHashSet();
        var checks = configuration["checks"]!.AsObject();
        foreach (var id in new[] { "WIN-001", "WIN-009", "WIN-012", "WIN-016", "WIN-025", "WIN-026", "WIN-035",
            "MAC-001", "MAC-006", "MAC-011", "MAC-013", "MAC-014", "MAC-015", "M365-004" })
        {
            Assert.Contains(id, active);
            Assert.Equal("assessed", checks[id]!["assessmentMode"]!.GetValue<string>());
        }
        // Facts are on but not assessed; WIN-016 uses the catalog the service keeps (2026-12-01).
        foreach (var id in new[] { "WIN-011", "WIN-015", "WIN-036", "MAC-016", "SYS-001" })
            Assert.Equal("informational", checks[id]!["assessmentMode"]!.GetValue<string>());
        foreach (var id in new[] { "SYS-005", "SYS-006", "SYS-007", "SYS-011" }) Assert.NotNull(checks[id]);
        Assert.Equal(tenant is null ? "informational" : "assessed", checks["WIN-010"]!["assessmentMode"]!.GetValue<string>());
        Assert.DoesNotContain(checks, c => c.Value is JsonObject entry && entry.ContainsKey("enabledReason"));
        // A full collection at least every 4 hours.
        Assert.True(configuration["agent"]!["scanIntervalHours"]!.GetValue<int>() <= 4);
    }
}

[Enforcement("portal_api")]
public sealed class StandardPolicyApiTests(PostgresFixture postgres) : IAsyncLifetime
{
    private ContractHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await StandardPolicyHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-352")]
    public async Task A_saved_policy_is_the_standard_whatever_the_editor_sent()
    {
        var org = await _host.OrganizationAsync();
        StandardPolicyHost.AssertStandard(await _host.PolicyAsync(org), null);
        // An old editor turns checks off and to «information only»: the service saves the standard all the same, settings kept.
        var configuration = await _host.PolicyAsync(org);
        configuration["activeCheckIds"] = new JsonArray(configuration["activeCheckIds"]!.AsArray()
            .Where(n => n!.GetValue<string>() is not ("WIN-009" or "WIN-012")).Select(n => n!.DeepClone()).ToArray());
        configuration["checks"]!["WIN-001"]!["assessmentMode"] = "informational";
        configuration["checks"]!["WIN-001"]!["parameters"]!["warnFreePercent"] = 25;
        configuration["agent"]!["scanIntervalHours"] = 24;
        var saved = await _host.Admin.SendAsync(HttpMethod.Post, $"/api/v1/organizations/{org}/policy-revisions",
            new JsonObject { ["configuration"] = configuration }.ToJsonString(), null, ifMatch: "\"1\"");
        Assert.Equal(HttpStatusCode.Created, saved.Status);
        var after = await _host.PolicyAsync(org);
        StandardPolicyHost.AssertStandard(after, null);
        Assert.Equal(25, after["checks"]!["WIN-001"]!["parameters"]!["warnFreePercent"]!.GetValue<int>());
        Assert.Equal(4, after["agent"]!["scanIntervalHours"]!.GetValue<int>());
        // A client may collect more often than the standard.
        after["agent"]!["scanIntervalHours"] = 2;
        Assert.Equal(HttpStatusCode.Created, (await _host.Admin.SendAsync(HttpMethod.Post, $"/api/v1/organizations/{org}/policy-revisions",
            new JsonObject { ["configuration"] = after.DeepClone() }.ToJsonString(), null, ifMatch: "\"2\"")).Status);
        Assert.Equal(2, (await _host.PolicyAsync(org))["agent"]!["scanIntervalHours"]!.GetValue<int>());
    }
}

[Enforcement("worker")]
public sealed class StandardPolicyWorkerTests(PostgresFixture postgres) : IAsyncLifetime
{
    private ContractHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await StandardPolicyHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    [Invariant("INV-353")]
    public async Task Recalculation_brings_an_earlier_policy_to_the_standard_and_a_server_check_without_a_source_waits()
    {
        var org = await _host.OrganizationAsync();
        var tenant = Guid.NewGuid();
        var now = _host.Clock.GetUtcNow();
        await using (var scope = await _host.Scopes.OrganizationAsync(org, ContractHost.Ct))
        {
            // A policy of the earlier rules: the core only, extra checks off, the tenant not named; Microsoft 365 is connected.
            var organization = await scope.Db.Organizations.SingleAsync(o => o.Id == org, ContractHost.Ct);
            var earlier = JsonNode.Parse((await scope.Db.PolicyRevisions.SingleAsync(p => p.OrganizationId == org, ContractHost.Ct)).Configuration)!.AsObject();
            earlier["activeCheckIds"] = new JsonArray(earlier["activeCheckIds"]!.AsArray().Where(n => n!.GetValue<string>() != "WIN-009")
                .Select(n => n!.DeepClone()).ToArray());
            earlier["checks"]!["WIN-009"]!["assessmentMode"] = "informational";
            earlier["agent"]!["scanIntervalHours"] = 24;
            scope.Db.PolicyRevisions.Add(new PolicyRevision { OrganizationId = org, Version = organization.NextPolicyVersion, EffectiveFrom = now,
                CreatedAt = now, Configuration = earlier.ToJsonString() });
            organization.NextPolicyVersion++;
            var connection = await scope.Db.TenantConnections.SingleOrDefaultAsync(c => c.OrganizationId == org, ContractHost.Ct);
            if (connection is null) scope.Db.TenantConnections.Add(connection = new TenantConnection { OrganizationId = org });
            connection.Status = "active"; connection.EntraTenantId = tenant; connection.ConnectedAt = now;
            await JobQueue.EnqueueAsync(scope, "recalculate_policy", org, "rule:" + Sikkerheit.Host.Assessment.RuleEngine.RuleVersion, null, now, ContractHost.Ct);
            await scope.CommitAsync(ContractHost.Ct);
        }
        var runner = _host.Factory.Services.GetRequiredService<JobRunner>();
        while (await runner.RunOnceAsync(ContractHost.Ct)) { }
        var standard = await _host.PolicyAsync(org);
        StandardPolicyHost.AssertStandard(standard, tenant);
        Assert.Equal(tenant.ToString(), standard["checks"]!["WIN-010"]!["parameters"]!["expectedTenantId"]!.GetValue<string>());
        await using var read = await _host.Scopes.OrganizationAsync(org, ContractHost.Ct);
        Assert.Equal(3, await read.Db.PolicyRevisions.CountAsync(p => p.OrganizationId == org, ContractHost.Ct));
        Assert.Null((await read.Db.PolicyRevisions.OrderByDescending(p => p.Version).FirstAsync(p => p.OrganizationId == org, ContractHost.Ct)).CreatedBy);
        // No backup data ever reached the service: the backup check waits for its source instead of being unknown.
        var backup = await read.Db.Assessments.Where(a => a.OrganizationId == org && a.CheckId == "SYS-005" && a.AssessmentScope == "current")
            .OrderByDescending(a => a.EvaluatedAt).FirstAsync(ContractHost.Ct);
        Assert.Equal(("informational", (string?)null), (backup.AssessmentMode, backup.Result));
        // A second run changes nothing: the standard is idempotent.
        await using (var again = await _host.Scopes.OrganizationAsync(org, ContractHost.Ct))
        {
            await JobQueue.EnqueueAsync(again, "recalculate_policy", org, "test:again", null, _host.Clock.GetUtcNow(), ContractHost.Ct);
            await again.CommitAsync(ContractHost.Ct);
        }
        while (await runner.RunOnceAsync(ContractHost.Ct)) { }
        await using var last = await _host.Scopes.OrganizationAsync(org, ContractHost.Ct);
        Assert.Equal(3, await last.Db.PolicyRevisions.CountAsync(p => p.OrganizationId == org, ContractHost.Ct));
    }
}
