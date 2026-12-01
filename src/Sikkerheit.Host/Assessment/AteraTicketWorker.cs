using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

/// <summary>Scoped outbox worker. A potentially accepted POST is never replayed; uncertainty requires reconciliation.</summary>
public sealed class AteraTicketWorker(DbScopes scopes, AteraTicketClient client, AteraTicketOptions options,
    TimeProvider clock, ILogger<AteraTicketWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (Exception error) when (error is not OperationCanceledException)
            { logger.LogError("Atera ticket worker failed ({ErrorType}); no ambiguous POST will be replayed", error.GetType().Name); }
            await Task.Delay(TimeSpan.FromMinutes(5), clock, stoppingToken);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        if (!options.Enabled) return;
        if (options.Customers.Count > 200 || options.Customers.Values.Select(m => m.CustomerId).Distinct().Count() != options.Customers.Count)
            throw new InvalidOperationException("Atera requires explicit, unique customer mappings");
        foreach (var (org, mapping) in options.Customers)
        {
            await using (var prepare = await scopes.OrganizationAsync(org, ct))
            {
                var organization = await OrganizationLifecycle.FindAsync(prepare, forUpdate: true, ct);
                if (organization is not { Status: "active" }) continue;
                await AteraDeliveryStore.PrepareAsync(prepare, mapping, organization.ReportLanguage, clock.GetUtcNow(), ct);
                await prepare.CommitAsync(ct);
            }
            if (!options.LiveWritesApproved || !options.ApiContractApproved) continue;
            IReadOnlyList<AteraDelivery> uncertain;
            await using (var scan = await scopes.OrganizationAsync(org, ct))
            {
                if (await OrganizationLifecycle.FindAsync(scan, forUpdate: true, ct) is not { Status: "active" }) continue;
                uncertain = await AteraDeliveryStore.UncertainAsync(scan, clock.GetUtcNow(), ct);
                await scan.CommitAsync(ct);
            }
            foreach (var item in uncertain.Where(d => d.CustomerId == mapping.CustomerId))
            {
                var ticket = await client.ReconcileAsync(item, ct);
                if (ticket is null) continue;
                await using var reconciled = await scopes.OrganizationAsync(org, ct);
                await AteraDeliveryStore.CompleteAsync(reconciled, item.Id, "created", ticket, clock.GetUtcNow(), ct);
                await reconciled.CommitAsync(ct);
            }
            for (var i = 0; i < 10; i++)
            {
                AteraDelivery? delivery;
                await using (var claim = await scopes.OrganizationAsync(org, ct))
                {
                    if (await OrganizationLifecycle.FindAsync(claim, forUpdate: true, ct) is not { Status: "active" }) break;
                    delivery = await AteraDeliveryStore.ClaimAsync(claim, mapping, clock.GetUtcNow(), ct);
                    await claim.CommitAsync(ct);
                }
                if (delivery is null) break;
                string state;
                long? ticket = null;
                try { ticket = await client.CreateAsync(delivery, ct); state = "created"; }
                catch (AteraDeliveryException error) { state = error.Uncertain ? "uncertain" : "failed"; }
                catch (Exception error) when (error is InvalidOperationException or IOException or UnauthorizedAccessException)
                { state = "uncertain"; }
                // A cancellation or database failure after POST leaves 'sending', which expires to 'uncertain'.
                await using var result = await scopes.OrganizationAsync(org, ct);
                await AteraDeliveryStore.CompleteAsync(result, delivery.Id, state, ticket, clock.GetUtcNow(), ct);
                await result.CommitAsync(ct);
                if (state != "created") return;
            }
        }
    }
}
