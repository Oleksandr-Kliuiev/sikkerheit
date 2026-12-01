using Npgsql;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalTransportAuthorityTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("ssh-audit")]
    [InlineData("testssl")]
    public async Task Exact_transport_approval_commits_charges_and_authenticated_minimized_receipt(string adapter)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres,adapter);
        await f.QueueAsync();var lease=await f.ClaimAsync();await f.BeginAsync(lease);
        var evidence=await f.TransportEvidenceAsync(lease);var receipt=await f.CompleteAsync(lease,evidence);
        Assert.Equal("managed_runner",receipt.SourceKind);Assert.Equal("completed",receipt.State);
        var execution=await f.ExecutionAsync();Assert.Equal(1,execution.TcpConnections);Assert.Equal(8192,execution.TransferBytes);
        Assert.Equal(0,execution.DnsRequests);Assert.Equal(0,execution.PolicyRequests);Assert.Equal(1,execution.Normalizations);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await using var command=new NpgsqlCommand("select manifest::text from external_execution where run_id=@run",db.Connection,db.Transaction);
        command.Parameters.AddWithValue("run",f.Run);var manifest=(string)(await command.ExecuteScalarAsync(Ct))!;
        Assert.Contains("tcpConnections",manifest,StringComparison.Ordinal);Assert.Contains("transferBytes",manifest,StringComparison.Ordinal);
        Assert.Equal(adapter=="testssl",manifest.Contains("gost_engine",StringComparison.Ordinal));
        await Assert.ThrowsAsync<JobLeaseLostException>(()=>f.TransportAuthority(lease).ReserveConnectionAsync(Ct));
    }

    [Fact]
    public async Task Reclaim_keeps_original_deadline_and_reservations_and_fences_the_old_owner()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres,"ssh-audit");
        await f.QueueAsync();var first=await f.ClaimAsync();await f.BeginAsync(first);
        await f.TransportAuthority(first).ReserveConnectionAsync(Ct);await f.TransportAuthority(first).ReserveBytesAsync(8192,Ct);
        var before=await f.ExecutionAsync();f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(2));
        var second=await f.ClaimAsync();await f.BeginAsync(second);
        await Assert.ThrowsAsync<JobLeaseLostException>(()=>f.TransportAuthority(first).ReserveBytesAsync(8192,Ct));
        var after=await f.ExecutionAsync();Assert.Equal(before.DeadlineAt,after.DeadlineAt);Assert.Equal(before.StartedAt,after.StartedAt);
        Assert.Equal(before.TcpConnections,after.TcpConnections);Assert.Equal(before.TransferBytes,after.TransferBytes);
        await f.TransportAuthority(second).ReserveConnectionAsync(Ct);Assert.Equal(2,(await f.ExecutionAsync()).TcpConnections);
    }

    [Theory]
    [InlineData("scope")]
    [InlineData("cancel")]
    [InlineData("organization")]
    [InlineData("approval")]
    [InlineData("deadline")]
    public async Task Fresh_authority_is_required_before_every_transport_effect(string change)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres,"ssh-audit");
        await f.QueueAsync();var lease=await f.ClaimAsync();await f.BeginAsync(lease);
        if(change=="scope") await f.ExecuteAsync("update external_scope set quarantined_at=@now where id=@scope");
        if(change=="cancel") await f.ExecuteAsync("update external_execution set cancel_requested_at=@now,cancel_requested_by=@actor where run_id=@run",c=>c.Parameters.AddWithValue("actor",f.Actor));
        if(change=="organization") await f.ExecuteAsync("update organization set status='disabled' where id=@org");
        if(change=="deadline") f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(91));
        var authority=f.TransportAuthority(lease,change=="approval" ? new([]) : null);
        await Assert.ThrowsAsync<ExternalValidationException>(()=>authority.ReserveConnectionAsync(Ct));
        await Assert.ThrowsAsync<ExternalValidationException>(()=>authority.ReserveBytesAsync(8192,Ct));
        Assert.Equal(0,(await f.ExecutionAsync()).TcpConnections);Assert.Equal(0,(await f.ExecutionAsync()).TransferBytes);
    }

    [Theory]
    [InlineData("tcp",1024)]
    [InlineData("bytes",134217728)]
    public async Task Full_organization_window_prevents_a_run_charge_atomically(string operation,int maximum)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres,"testssl");
        await f.QueueAsync();var lease=await f.ClaimAsync();await f.BeginAsync(lease);
        await f.ExecuteAsync("insert into external_budget(organization_id,window_start,operation,used) values (@org,@now,@op,@maximum)",c=>
        { c.Parameters.AddWithValue("op",operation);c.Parameters.AddWithValue("maximum",maximum); });
        await Assert.ThrowsAsync<ExternalValidationException>(()=>operation=="tcp" ? f.TransportAuthority(lease).ReserveConnectionAsync(Ct)
            : f.TransportAuthority(lease).ReserveBytesAsync(8192,Ct));
        Assert.Equal(0,(await f.ExecutionAsync()).TcpConnections);Assert.Equal(0,(await f.ExecutionAsync()).TransferBytes);
    }

    [Fact]
    public async Task Database_rejects_counter_rollback_and_transport_authority_rejects_a_dns_job()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres,"ssh-audit");
        await f.QueueAsync();var lease=await f.ClaimAsync();await f.BeginAsync(lease);
        await f.TransportAuthority(lease).ReserveBytesAsync(8192,Ct);
        await Assert.ThrowsAsync<PostgresException>(()=>f.ExecuteAsync("update external_execution set transfer_bytes=0 where run_id=@run"));
        Assert.Equal(8192,(await f.ExecutionAsync()).TransferBytes);
        await using var dns=await ExternalManagedFixture.CreateAsync(postgres);await dns.QueueAsync();var dnsLease=await dns.ClaimAsync();await dns.BeginAsync(dnsLease);
        await Assert.ThrowsAsync<ExternalValidationException>(()=>dns.TransportAuthority(dnsLease).ReserveConnectionAsync(Ct));
    }
}
