using System.Net;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class ExternalDomainInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-293")]
    public async Task Late_old_import_and_pending_run_do_not_override_current_terminal_projection()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        var current = await f.RunAsync(); f.Advance();
        var report = f.Api.Report(); report["toolVersion"] = "6.0.4";
        Assert.Equal(HttpStatusCode.OK, (await f.Api.ImportAsync(report)).Status);
        await f.QueueAsync();
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, TestContext.Current.CancellationToken);
        Assert.Equal(current, (await ExternalDomainInputs.ReadAsync(db, f.Api.Asset, TestContext.Current.CancellationToken))["spf"].RunId);
    }

    [Fact]
    [Invariant("INV-293")]
    public async Task New_cancelled_attempt_cannot_resurrect_a_previous_pass()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); await f.RunAsync();
        var run = await f.QueueAsync();
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Technician.SendAsync(HttpMethod.Post,
            f.Api.Path + $"/runs/{run}/cancel", null, "ExternalExecution")).Status);
        await f.DrainAsync(); Assert.Equal("unknown", (await f.StateAsync()).Assessments["DNS-001"].Result);
    }

    [Fact]
    [Invariant("INV-294")]
    public async Task Repeated_different_scope_passes_cannot_close_the_original_failure()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); f.BroadSpf(); await f.RunAsync();
        var original = Assert.Single((await f.StateAsync()).Findings).SourceBinding;
        var scope = await f.NewScopeAsync(); f.Runner.SpfFacts = null; await f.RunAsync(scope); await f.RunAsync(scope);
        var state = await f.StateAsync(); var finding = Assert.Single(state.Findings);
        Assert.Equal("open", finding.TechnicalState); Assert.Equal(original, finding.SourceBinding);
        Assert.Equal("unknown", state.Assessments["DNS-001"].Result);
    }
}
