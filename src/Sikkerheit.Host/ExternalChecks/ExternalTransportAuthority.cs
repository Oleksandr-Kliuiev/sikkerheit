using System.Net;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;

namespace Sikkerheit.Host.ExternalChecks;

public interface IExternalTransportAuthority
{
    Task AssertActiveAsync(CancellationToken ct);
    Task ReserveConnectionAsync(CancellationToken ct);
    Task ReserveBytesAsync(int count,CancellationToken ct);
}

public static class ExternalTransportLimits
{
    public const int Connections=256;
    public const int Concurrent=2;
    public const int ChunkBytes=8192;
    public const int ConnectionBytes=4194304;
    public const long TotalBytes=33554432;
    public static readonly TimeSpan Idle=TimeSpan.FromSeconds(3);
}

/// <summary>Host commits a reservation before a connect or forwarding bytes. Retries retain all previous charges.</summary>
internal sealed class ExternalPersistentTransportAuthority(DbScopes scopes,JobLease lease,Guid runId,
    ExternalManagedRegistry registry,TimeProvider clock) : IExternalTransportAuthority
{
    public async Task AssertActiveAsync(CancellationToken ct)
    {
        await using var scope=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        var context=await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,true,ct);
        RequireTransport(context);
        await scope.CommitAsync(ct);
    }

    public Task ReserveConnectionAsync(CancellationToken ct)=>ReserveAsync("tcp",1,ct);
    public Task ReserveBytesAsync(int count,CancellationToken ct)=>ReserveAsync("bytes",count,ct);

    private async Task ReserveAsync(string operation,int count,CancellationToken ct)
    {
        if (count<1 || count>(operation=="bytes" ? ExternalTransportLimits.ChunkBytes : 1))
            throw new ExternalValidationException("invalid_execution_operation");
        await using var scope=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        var context=await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,true,ct);
        RequireTransport(context);
        var (column,maximum)=operation=="tcp" ? ("tcp_connections",(long)ExternalTransportLimits.Connections)
            : ("transfer_bytes",ExternalTransportLimits.TotalBytes);
        await ExternalExecutionData.ReserveOrganizationAsync(scope,operation,clock.GetUtcNow(),ct,count);
        await using var command=new NpgsqlCommand($"""
            update external_execution set {column}={column}+@amount where organization_id=@org and run_id=@run
                and {column}<=@maximum-@amount
            """,scope.Connection,scope.Transaction);
        ExternalExecutionData.Bind(command,scope,runId);command.Parameters.AddWithValue("amount",count);
        command.Parameters.AddWithValue("maximum",maximum);
        if (await command.ExecuteNonQueryAsync(ct)!=1) throw new ExternalValidationException("execution_budget");
        await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,true,ct);
        await scope.CommitAsync(ct);
    }

    private static void RequireTransport(ExternalManagedContext context)
    {
        if (context.Binding.Adapter is not ("testssl" or "ssh-audit" or "nuclei") || context.Target.Kind!="service")
            throw new ExternalValidationException("invalid_execution_operation");
    }
}

public interface IExternalTransportResolver
{
    Task<IReadOnlyList<IPAddress>> ResolveAsync(ExternalTarget target,CancellationToken ct);
}

/// <summary>Resolve once before issuing a capability. No container DNS or connect-time re-resolution.</summary>
public sealed class ExternalTransportResolver : IExternalTransportResolver
{
    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(ExternalTarget target,CancellationToken ct)
    {
        if (target.Kind!="service" || target.Port is null) throw new ExternalValidationException("invalid_target");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var addresses=IPAddress.TryParse(target.Host,out var address) ? [address] : await Dns.GetHostAddressesAsync(target.Host,deadline.Token);
            return ExternalNetwork.PinPublicAddresses(addresses);
        }
        catch (OperationCanceledException) when(!ct.IsCancellationRequested) { throw new ExternalValidationException("normalizer_timeout"); }
        catch (System.Net.Sockets.SocketException) { throw new ExternalValidationException("normalizer_unavailable"); }
    }
}
