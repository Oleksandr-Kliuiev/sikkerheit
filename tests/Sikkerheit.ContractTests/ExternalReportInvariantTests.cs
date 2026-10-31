using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class ExternalReportInvariantTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("scopeId")][InlineData("toolSha256")][InlineData("sourceBinding")]
    [Invariant("INV-295")]
    public async Task A_different_validly_shaped_source_context_cannot_be_published_as_the_original_evidence(string field)
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); await f.RunAsync();
        var assessment = (await f.StateAsync()).Assessments["DNS-001"];
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var observation = await db.Db.Observations.SingleAsync(o => o.Id == assessment.ObservationId, Ct);
        var evidence = JsonNode.Parse(observation.Evidence!)!.AsObject();
        evidence[field] = field == "scopeId" ? Guid.NewGuid().ToString("D") : new string('f', 64);
        observation.Evidence = evidence.ToJsonString(); await db.Db.SaveChangesAsync(Ct);
        var organization = (await OrganizationLifecycle.FindAsync(db, false, Ct))!;
        var report = new Sikkerheit.Host.Data.Report { Id = Guid.NewGuid(), OrganizationId = f.Api.Org,
            PeriodStart = f.Now.AddDays(-1), PeriodEnd = f.Now.AddSeconds(1), Timezone = "Europe/Oslo", Language = "en" };
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReportBuilder.BuildAsync(db, organization, report, f.Now.AddHours(1), Ct));
        Assert.Empty(await db.Db.Reports.ToListAsync(Ct));
    }

    [Fact]
    [Invariant("INV-295")]
    public async Task Real_managed_execution_secrets_do_not_flow_into_the_public_snapshot_projection()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); var id = await f.RunAsync();
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var sources = await ExternalReportSources.ReadAsync(db, new[] { id }, Ct);
        var source = sources[id]; Assert.NotNull(source.Execution?.Manifest);
        var raw = JsonSerializer.Serialize(source);
        Assert.DoesNotContain("signature", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token", raw, StringComparison.OrdinalIgnoreCase);
        Assert.NotEmpty(source.Execution.Manifest!.Value.GetProperty("receipts").EnumerateArray());
    }
}
