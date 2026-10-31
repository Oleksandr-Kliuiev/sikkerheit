using System.Text;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.ExternalChecks;

internal static class ExternalManagedCompletion
{
    internal static async Task<ExternalImportReceipt> CompleteAsync(DbScope scope,JobLease lease,Guid runId,
        ExternalManagedRegistry registry,ReadOnlyMemory<byte> report,IReadOnlyList<ExternalDnsAttestedOutput> outputs,
        ReadOnlyMemory<byte> authenticationKey,TimeProvider clock,CancellationToken ct)
    {
        var context=await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,requireClaim:true,ct);
        var verified=ExternalManagedEvidence.Verify(context,lease,report,outputs,authenticationKey.Span,clock.GetUtcNow(),registry.TransportSlots);
        await ExternalManagedRuns.LockAsync(scope,lease,runId,registry,clock,requireClaim:true,ct);
        var now=clock.GetUtcNow();
        await using var command=new NpgsqlCommand("""
            update external_run set state=@state,completed_at=@completed,received_at=@now,source_kind='managed_runner',
                report_sha256=@digest,report=@report where organization_id=@org and id=@run and state='running';
            update external_execution set state=@state,finished_at=@now,manifest=@manifest
                where organization_id=@org and run_id=@run and state='running'
            """,scope.Connection,scope.Transaction);
        ExternalExecutionData.Bind(command,scope,runId); command.Parameters.AddWithValue("state",verified.Result.State);
        command.Parameters.AddWithValue("completed",verified.Result.CompletedAt); command.Parameters.AddWithValue("now",now);
        command.Parameters.AddWithValue("digest",verified.Result.Digest);
        command.Parameters.AddWithValue("report",NpgsqlDbType.Jsonb,Encoding.UTF8.GetString(verified.Report));
        command.Parameters.AddWithValue("manifest",NpgsqlDbType.Jsonb,verified.Manifest);
        if (await command.ExecuteNonQueryAsync(ct)!=2) throw new ExternalValidationException("report_receipt_conflict");
        await DomainAssessment.RefreshAsync(scope,context.Binding.AssetId,now,"source_change",ct);
        if (!await lease.HoldActiveAsync(scope,clock.GetUtcNow(),ct)) throw new JobLeaseLostException();
        if (clock.GetUtcNow()>=context.Execution.DeadlineAt || clock.GetUtcNow()>=context.Binding.ScopeExpiresAt)
            throw new ExternalValidationException("execution_deadline");
        AuditLog.System(scope,"external.managed_report","external_run",runId.ToString("D"),lease.JobId.ToString("D"));
        await lease.CompleteAsync(scope,ct);
        return new(runId,verified.Result.Digest,"managed_runner",verified.Result.State,verified.Result.Coverage,false);
    }

    internal static async Task CloseWithoutEvidenceAsync(DbScope scope,JobLease lease,Guid runId,string state,string reason,
        TimeProvider clock,CancellationToken ct)
    {
        if (state is not ("failed" or "cancelled") || reason is not ("scope_inactive" or "organization_inactive" or "approval_removed"
            or "execution_budget" or "execution_deadline" or "normalizer_failed" or "cancelled"))
            throw new ExternalValidationException("invalid_execution_failure");
        await ExternalManagedRuns.HoldAsync(scope,lease,runId,clock.GetUtcNow(),ct);
        var organization=await OrganizationLifecycle.LockAsync(scope,ct);
        var run=await ExternalIntake.FindAsync(scope,runId,ct);
        var now=clock.GetUtcNow();
        await ExternalManagedRuns.HoldAsync(scope,lease,runId,now,ct);
        if (organization is not null && run is not null)
        {
            if (run.ExecutionMode!="managed") throw new ExternalValidationException("run_receipt_conflict");
            await using var command=new NpgsqlCommand("""
                update external_run set state=@state,completed_at=@now where organization_id=@org and id=@run and state in ('queued','running');
                update external_execution set state=@state,finished_at=@now,reason_code=@reason,job_id=@job,lease_token=@token
                    where organization_id=@org and run_id=@run and state in ('queued','running')
                """,scope.Connection,scope.Transaction);
            ExternalExecutionData.Bind(command,scope,runId); command.Parameters.AddWithValue("state",state);
            command.Parameters.AddWithValue("now",now); command.Parameters.AddWithValue("reason",reason);
            command.Parameters.AddWithValue("job",lease.JobId); command.Parameters.AddWithValue("token",lease.Token);
            if (await command.ExecuteNonQueryAsync(ct)>0)
            {
                AuditLog.System(scope,"external.managed_stop","external_run",runId.ToString("D"),lease.JobId.ToString("D"));
                var authorization=await ExternalScopes.FindAsync(scope,run.ScopeId,run.ScopeRevision,ct);
                if (authorization is not null) await DomainAssessment.RefreshAsync(scope,authorization.AssetId,now,"source_change",ct);
            }
        }
        await lease.CompleteAsync(scope,ct);
    }
}
