using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

internal static class DomainRecalculation
{
    internal static async Task RunAsync(DbScopes scopes, JobLease lease, TimeProvider clock, string cause, CancellationToken ct)
    {
        var org = lease.OrganizationId!.Value;
        IReadOnlyList<Guid> ids;
        await using (var list = await scopes.OrganizationAsync(org, ct))
        {
            ids = (await ExternalDomainInputs.ActiveAssetsAsync(list, ct))
                .Concat(await ExternalServiceInputs.ActiveAssetsAsync(list, ct)).ToArray();
        }
        foreach (var id in ids)
        {
            await using var scope = await scopes.OrganizationAsync(org, ct);
            if (!await lease.HoldAsync(scope, ct)) throw new JobLeaseLostException();
            if (await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct) is not { Status: "active" }) continue;
            await DomainAssessment.RefreshAsync(scope, id, clock.GetUtcNow(), cause, ct);
            await scope.CommitAsync(ct);
        }
    }
}
