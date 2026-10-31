using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Bounded recurrence owner, called by Scheduler after its platform transaction commits.</summary>
public sealed class ExternalScheduleDispatcher(DbScopes scopes, ExternalManagedRegistry registry,
    ExternalManagedOptions options, TimeProvider clock, ILogger<ExternalScheduleDispatcher> logger)
{
    public const int PerOrganizationTick = 20;

    public async Task RunOnceAsync(IEnumerable<Guid> organizations, CancellationToken ct)
    {
        if (!options.Enabled) return;
        foreach (var org in organizations.Distinct())
        {
            try { await DispatchAsync(org, ct); }
            catch (Exception error) when (error is not OperationCanceledException)
            { logger.LogError(error, "External recurrence tick failed for organization {OrganizationId}", org); }
        }
    }

    public async Task DispatchAsync(Guid org, CancellationToken ct)
    {
        if (!options.Enabled) return;
        await using var scope = await scopes.OrganizationAsync(org, ct);
        if ((await OrganizationLifecycle.LockAsync(scope, ct))?.Status != "active") return;
        var ids = new List<Guid>();
        await using (var due = new NpgsqlCommand("""
            select id from external_schedule where organization_id=@org and disabled_at is null and quarantined_at is null
                and next_due_at<=@now order by next_due_at,id limit @take
            """, scope.Connection, scope.Transaction))
        {
            due.Parameters.AddWithValue("org", org); due.Parameters.AddWithValue("now", clock.GetUtcNow());
            due.Parameters.AddWithValue("take", PerOrganizationTick);
            await using var reader = await due.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) ids.Add(reader.GetGuid(0));
        }
        foreach (var id in ids)
        {
            var row = (await ExternalSchedules.FindAsync(scope, id, ct, true))!;
            var now = clock.GetUtcNow();
            if (row.DisabledAt is not null || row.QuarantinedAt is not null
                || ExternalScheduleTime.Due(row.Cadence, row.NextDueAt, now) is not { } slot) continue;
            Guid? runId = null;
            var outcome = "missed_window";
            if (slot.InWindow)
            {
                // A failed reservation must not leave budget charges or partially created rows in this tick.
                await scope.Transaction.SaveAsync("external_schedule_attempt", ct);
                try
                {
                    var binding = await ExternalIntake.LoadBindingAsync(scope, row.ScopeId, row.ScopeRevision, id, now, now, ct);
                    registry.Require(binding);
                    if (await ActiveAssetExecutionAsync(scope, binding.AssetId, ct)) outcome = "execution_active";
                    else
                    {
                        var run = await ExternalManagedRuns.CreateAsync(scope, Guid.CreateVersion7(), row.ScopeId,
                            row.ScopeRevision, row.CreatedBy, registry, clock, ct);
                        runId = run.Id; outcome = "queued";
                    }
                }
                catch (ExternalValidationException error) when (error.Code is "scope_inactive" or "approval_removed" or "execution_budget")
                {
                    await scope.Transaction.RollbackAsync("external_schedule_attempt", ct);
                    outcome = error.Code;
                }
                await scope.Transaction.ReleaseAsync("external_schedule_attempt", ct);
            }
            await using var advance = new NpgsqlCommand("""
                update external_schedule set next_due_at=@next,last_due_at=@due,last_run_id=@run,last_outcome=@outcome
                where organization_id=@org and id=@id
                """, scope.Connection, scope.Transaction);
            ExternalSchedules.Bind(advance, scope, id);
            advance.Parameters.AddWithValue("next", slot.Next); advance.Parameters.AddWithValue("due", slot.Due);
            advance.Parameters.AddWithValue("run", NpgsqlDbType.Uuid, (object?)runId ?? DBNull.Value);
            advance.Parameters.AddWithValue("outcome", outcome); await advance.ExecuteNonQueryAsync(ct);
            AuditLog.System(scope, "external.schedule_slot", "external_schedule", id.ToString("D"), id.ToString("D"),
                new { dueAt = slot.Due, nextDueAt = slot.Next, skippedPeriods = slot.Skipped, runId, outcome });
        }
        await scope.CommitAsync(ct);
    }

    private static async Task<bool> ActiveAssetExecutionAsync(DbScope scope, Guid assetId, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select exists(select 1 from external_run r join external_scope s
                on (s.organization_id,s.id,s.revision)=(r.organization_id,r.scope_id,r.scope_revision)
                where r.organization_id=@org and s.asset_id=@asset and r.execution_mode='managed' and r.state in ('queued','running'))
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("asset", assetId);
        return (bool)(await command.ExecuteScalarAsync(ct))!;
    }
}
