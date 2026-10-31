using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class ExternalManagedInvariantTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    [Fact]
    [Invariant("INV-289")]
    public async Task Expired_uncaptured_lease_has_no_new_effect()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.ExecuteAsync("update job set lease_until=@now where organization_id=@org");
        await Assert.ThrowsAsync<JobLeaseLostException>(()=>f.Authority(lease).ReserveAsync("dns",new string('d',64),Ct));
        Assert.Equal(0,(await f.ExecutionAsync()).DnsRequests);
    }

    [Fact]
    [Invariant("INV-289")]
    public async Task New_worker_cannot_repeat_a_consumed_policy_budget()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var first=await f.ClaimAsync(); await f.BeginAsync(first);
        await f.Authority(first).ReserveAsync("policy",new string('d',64),Ct); var second=await f.ClaimAsync(); await f.BeginAsync(second);
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.Authority(second).ReserveAsync("policy",new string('d',64),Ct))).Code);
        Assert.Equal(1,(await f.ExecutionAsync()).PolicyRequests);
    }

    [Fact]
    [Invariant("INV-290")]
    public async Task Operator_profile_is_not_managed_approval()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres);
        await Assert.ThrowsAsync<ExternalValidationException>(()=>f.QueueAsync(registry:new([])));
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct); Assert.Null(await ExternalIntake.FindAsync(db,f.Run,Ct));
    }

    [Fact]
    [Invariant("INV-290")]
    public async Task Valid_qualification_signature_and_operator_upload_cannot_assign_managed_provenance()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        var evidence=await f.EvidenceAsync(lease,"qualification");
        await Assert.ThrowsAsync<ExternalValidationException>(()=>f.CompleteAsync(lease,evidence));
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await Assert.ThrowsAsync<ExternalValidationException>(()=>ExternalIntake.ImportOperatorReportAsync(db,f.Run,evidence.Report,f.Clock.GetUtcNow(),Ct));
        Assert.Null((await ExternalIntake.FindAsync(db,f.Run,Ct))!.SourceKind);
    }
}
