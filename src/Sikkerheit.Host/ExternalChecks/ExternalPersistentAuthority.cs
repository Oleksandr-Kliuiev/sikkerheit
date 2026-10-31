using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Every effect reserves committed organization/run budgets under the same fresh lease and lifecycle locks.</summary>
internal sealed class ExternalPersistentAuthority(DbScopes scopes,JobLease lease,Guid runId,
    ExternalManagedRegistry registry,TimeProvider clock) : IExternalDnsAuthority
{
    public async Task AssertActiveAsync(CancellationToken ct)
    {
        await using var scope=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,requireClaim:true,ct);
        await scope.CommitAsync(ct);
    }

    public async Task ReserveAsync(string operation,string identity,CancellationToken ct)
    {
        if (operation is not ("dns" or "policy" or "normalize") || (operation=="normalize"
            ? !ValidRound(identity) : !ExternalNormalizerAuthentication.IsHash(identity)))
            throw new ExternalValidationException("invalid_execution_operation");
        await using var scope=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,requireClaim:true,ct);
        var now=clock.GetUtcNow();
        await ExternalExecutionData.ReserveOrganizationAsync(scope,operation,now,ct);
        var (column,maximum)=operation switch { "dns"=>("dns_requests",256),"policy"=>("policy_requests",1),_ =>("normalizations",32) };
        // The identifier comes exclusively from the closed switch above, never caller text.
        await using var command=new NpgsqlCommand($"update external_execution set {column}={column}+1 where organization_id=@org and run_id=@run and {column}<@maximum",scope.Connection,scope.Transaction);
        ExternalExecutionData.Bind(command,scope,runId); command.Parameters.AddWithValue("maximum",maximum);
        if (await command.ExecuteNonQueryAsync(ct)!=1) throw new ExternalValidationException("execution_budget");
        await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,requireClaim:true,ct);
        await scope.CommitAsync(ct);
    }

    private static bool ValidRound(string identity)=>identity.StartsWith("round:",StringComparison.Ordinal)
        && int.TryParse(identity.AsSpan(6),System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out var round)
        && round is >=1 and <=ExternalDnsCoordinator.MaximumRounds
        && identity=="round:"+round.ToString(System.Globalization.CultureInfo.InvariantCulture);
}
