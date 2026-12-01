using Npgsql;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalManagedAuthorityTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;
    private static string Identity=>new('d',64);

    [Fact]
    public async Task Create_is_atomic_approved_and_idempotent_and_operator_upload_cannot_race_it()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres);
        var run=await f.QueueAsync(); Assert.Equal("managed",run.ExecutionMode); Assert.Equal("queued",run.State);
        Assert.Equal(run,await f.QueueAsync());
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        Assert.Equal("run_receipt_conflict",(await Assert.ThrowsAsync<ExternalValidationException>(()=>
            ExternalIntake.ImportOperatorReportAsync(db,f.Run,"{}"u8.ToArray(),f.Clock.GetUtcNow(),Ct))).Code);
        await using var count=new NpgsqlCommand("select (select count(*) from external_execution),(select sum(used) from external_budget),(select count(*) from job where organization_id=@org)",db.Connection,db.Transaction);
        count.Parameters.AddWithValue("org",f.Org); await using var r=await count.ExecuteReaderAsync(Ct); Assert.True(await r.ReadAsync(Ct));
        Assert.Equal(1L,r.GetInt64(0)); Assert.Equal(1L,r.GetInt64(1)); Assert.Equal(1L,r.GetInt64(2));
    }

    [Fact]
    public async Task Unapproved_profile_creates_no_run_job_or_budget()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres);
        Assert.Equal("approval_removed",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.QueueAsync(registry:new([])))).Code);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct); Assert.Null(await ExternalIntake.FindAsync(db,f.Run,Ct));
        await using var command=new NpgsqlCommand("select (select count(*) from external_execution)+(select count(*) from external_budget)+(select count(*) from job where organization_id=@org)",db.Connection,db.Transaction);
        command.Parameters.AddWithValue("org",f.Org); Assert.Equal(0L,await command.ExecuteScalarAsync(Ct));
    }

    [Theory]
    [InlineData("dns")]
    [InlineData("policy")]
    [InlineData("normalize")]
    public async Task Committed_budget_survives_new_authority_instances(string operation)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.Authority(lease).ReserveAsync(operation,operation=="normalize" ? "round:1" : Identity,Ct);
        var execution=await f.ExecutionAsync();
        Assert.Equal(operation=="dns" ? 1 : 0,execution.DnsRequests); Assert.Equal(operation=="policy" ? 1 : 0,execution.PolicyRequests);
        Assert.Equal(operation=="normalize" ? 1 : 0,execution.Normalizations);
        await f.Authority(lease).AssertActiveAsync(Ct);
        Assert.Equal(execution,await f.ExecutionAsync());
    }

    [Fact]
    public async Task Concurrent_policy_reservations_allow_only_one_and_do_not_charge_rejected_effects()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        async Task<bool> Reserve()
        { try { await f.Authority(lease).ReserveAsync("policy",Identity,Ct); return true; } catch (ExternalValidationException e) when(e.Code=="execution_budget") { return false; } }
        var accepted=await Task.WhenAll(Enumerable.Range(0,8).Select(_=>Reserve())); Assert.Single(accepted,v=>v);
        Assert.Equal(1,(await f.ExecutionAsync()).PolicyRequests);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await using var count=new NpgsqlCommand("select used from external_budget where operation='policy'",db.Connection,db.Transaction);
        Assert.Equal(1,await count.ExecuteScalarAsync(Ct));
    }

    [Theory]
    [InlineData("dns",1024)]
    [InlineData("normalize",128)]
    [InlineData("policy",20)]
    public async Task Organization_window_is_atomic_and_persistent_across_runs(string operation,int maximum)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.ExecuteAsync("insert into external_budget(organization_id,window_start,operation,used) values (@org,@now,@op,@used)",c=>
        { c.Parameters.AddWithValue("op",operation); c.Parameters.AddWithValue("used",maximum); });
        var before=await f.ExecutionAsync();
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>
            f.Authority(lease).ReserveAsync(operation,operation=="normalize" ? "round:1" : Identity,Ct))).Code);
        Assert.Equal(before,await f.ExecutionAsync());
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("retired")]
    [InlineData("quarantine")]
    [InlineData("disabled")]
    [InlineData("approval")]
    public async Task Authority_revalidates_every_permission_before_reserving(string change)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        switch(change)
        {
            case "revoked": await f.ExecuteAsync("update external_scope set revoked_at=@now,revoked_by=@actor where id=@scope",c=>c.Parameters.AddWithValue("actor",f.Actor)); break;
            case "quarantine": await f.ExecuteAsync("update external_scope set quarantined_at=@now where id=@scope"); break;
            case "retired": await f.ExecuteAsync("update external_asset set status='retired',revision=revision+1,updated_at=@now where organization_id=@org"); break;
            case "disabled": await f.ExecuteAsync("update organization set status='disabled' where id=@org"); break;
        }
        var authority=f.Authority(lease,change=="approval" ? new([]) : null);
        await Assert.ThrowsAsync<ExternalValidationException>(()=>authority.ReserveAsync("dns",Identity,Ct));
        Assert.Equal(0,(await f.ExecutionAsync()).DnsRequests);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("recaptured")]
    [InlineData("wrong_input")]
    [InlineData("wrong_org")]
    public async Task Stale_or_misbound_lease_has_no_effect_even_if_no_new_owner_wrote_a_receipt(string change)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        if (change=="expired") await f.ExecuteAsync("update job set lease_until=@now where organization_id=@org");
        if (change=="recaptured") await f.ClaimAsync();
        if (change=="wrong_input") lease=lease with { InputId=Guid.NewGuid().ToString("D") };
        if (change=="wrong_org") lease=lease with { OrganizationId=Guid.NewGuid() };
        await Assert.ThrowsAsync<JobLeaseLostException>(()=>f.Authority(lease).ReserveAsync("dns",Identity,Ct));
        Assert.Equal(0,(await f.ExecutionAsync()).DnsRequests);
    }

    [Fact]
    public async Task Recapture_keeps_the_original_deadline_and_used_budget()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var first=await f.ClaimAsync(); await f.BeginAsync(first);
        await f.Authority(first).ReserveAsync("policy",Identity,Ct); var before=await f.ExecutionAsync();
        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(10)); var second=await f.ClaimAsync(); await f.BeginAsync(second);
        var after=await f.ExecutionAsync(); Assert.Equal(before.StartedAt,after.StartedAt); Assert.Equal(before.DeadlineAt,after.DeadlineAt);
        Assert.Equal(1,after.PolicyRequests); Assert.Equal(second.Token,after.LeaseToken);
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.Authority(second).ReserveAsync("policy",Identity,Ct))).Code);
        f.Clock.Freeze(before.DeadlineAt!.Value);
        Assert.Equal("execution_deadline",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.Authority(second).ReserveAsync("dns",Identity,Ct))).Code);
    }

    [Theory]
    [InlineData("dns", "dns_requests",256)]
    [InlineData("normalize", "normalizations",32)]
    public async Task Per_run_cap_does_not_charge_the_organization_when_it_rejects_an_effect(string operation,string column,int maximum)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.ExecuteAsync($"update external_execution set {column}=@maximum where run_id=@run",c=>c.Parameters.AddWithValue("maximum",maximum));
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>
            f.Authority(lease).ReserveAsync(operation,operation=="normalize" ? "round:1" : Identity,Ct))).Code);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await using var count=new NpgsqlCommand("select count(*) from external_budget where operation=@op",db.Connection,db.Transaction);
        count.Parameters.AddWithValue("op",operation); Assert.Equal(0L,await count.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task Active_queue_cap_is_serialized_and_does_not_charge_a_rejected_start()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres);
        for (var i=0;i<20;i++) await f.QueueAsync(Guid.NewGuid());
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.QueueAsync())).Code);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct); Assert.Null(await ExternalIntake.FindAsync(db,f.Run,Ct));
        await using var count=new NpgsqlCommand("select used from external_budget where operation='start'",db.Connection,db.Transaction);
        Assert.Equal(20,await count.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task Exhausted_start_window_is_retained_and_a_new_utc_hour_gets_a_new_bucket()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres);
        await f.ExecuteAsync("insert into external_budget(organization_id,window_start,operation,used) values (@org,@now,'start',40)");
        Assert.Equal("execution_budget",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.QueueAsync())).Code);
        f.Clock.Freeze(f.Clock.GetUtcNow().AddHours(1)); await f.QueueAsync();
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await using var count=new NpgsqlCommand("select sum(used),count(*) from external_budget where operation='start'",db.Connection,db.Transaction);
        await using var reader=await count.ExecuteReaderAsync(Ct); Assert.True(await reader.ReadAsync(Ct)); Assert.Equal(41L,reader.GetInt64(0)); Assert.Equal(2L,reader.GetInt64(1));
    }
}
