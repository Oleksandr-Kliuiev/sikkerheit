using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.ExternalChecks;

internal sealed record ExternalManagedContext(ExternalRunRecord Run,ExternalReportBinding Binding,ExternalDnsApproval Approval,
    ExternalExecutionRecord Execution,string Domain)
{
    internal ExternalTarget Target { get; init; }=null!;
}

/// <summary>Managed-only mutations. A public operator upload cannot promote or complete a queued managed run.</summary>
internal static class ExternalManagedRuns
{
    internal const string JobType="external_dns";

    internal static async Task<ExternalRunRecord> CreateAsync(DbScope scope,Guid id,Guid scopeId,int revision,Guid actor,
        ExternalManagedRegistry registry,TimeProvider clock,CancellationToken ct)
    {
        if ((await OrganizationLifecycle.LockAsync(scope,ct))?.Status!="active") throw new ExternalValidationException("organization_inactive");
        var now=clock.GetUtcNow();
        var previous=await ExternalIntake.FindAsync(scope,id,ct);
        if (previous is not null)
        {
            if (previous.ScopeId!=scopeId || previous.ScopeRevision!=revision || previous.ExecutionMode!="managed")
                throw new ExternalValidationException("run_receipt_conflict");
            return previous;
        }
        if (await JobQueue.HasInputAsync(scope,JobType,scope.OrganizationId!.Value,id.ToString("D"),ct))
            throw new ExternalValidationException("run_receipt_conflict");
        var binding=await ExternalIntake.LoadBindingAsync(scope,scopeId,revision,id,now,now,ct);
        now=clock.GetUtcNow();
        if (now<binding.EarliestStartedAt || now>=binding.ScopeExpiresAt) throw new ExternalValidationException("scope_inactive");
        var approval=registry.Require(binding);
        await using (var quota=new NpgsqlCommand("select count(*) from external_execution where organization_id=@org and state in ('queued','running')",scope.Connection,scope.Transaction))
        {
            quota.Parameters.AddWithValue("org",ExternalAssets.Organization(scope));
            if ((long)(await quota.ExecuteScalarAsync(ct))!>=20) throw new ExternalValidationException("execution_budget");
        }
        await ExternalExecutionData.ReserveOrganizationAsync(scope,"start",now,ct);
        var run=await ExternalIntake.CreateManagedAsync(scope,id,scopeId,revision,actor,now,ct);
        await using var create=new NpgsqlCommand("""
            insert into external_execution(organization_id,run_id,created_at,runner_id,image_id,approval_sha256,state)
            values (@org,@run,@now,@runner,@image,@approval,'queued')
            """,scope.Connection,scope.Transaction);
        ExternalExecutionData.Bind(create,scope,id); create.Parameters.AddWithValue("now",now);
        create.Parameters.AddWithValue("runner",approval.RunnerId); create.Parameters.AddWithValue("image",approval.ImageId);
        create.Parameters.AddWithValue("approval",ExternalManagedRegistry.Hash(approval));
        await create.ExecuteNonQueryAsync(ct);
        await JobQueue.EnqueueAsync(scope,JobType,scope.OrganizationId,id.ToString("D"),null,now,ct);
        AuditLog.System(scope,"external.managed_queued","external_run",id.ToString("D"),id.ToString("D"));
        return run;
    }

    internal static async Task<ExternalManagedContext> BeginAsync(DbScope scope,JobLease lease,Guid runId,
        ExternalManagedRegistry registry,TimeProvider clock,CancellationToken ct)
    {
        var context=await LockAsync(scope,lease,runId,registry,clock,requireClaim:false,ct);
        var now=clock.GetUtcNow();
        var started=context.Execution.StartedAt ?? now;
        var deadline=context.Execution.DeadlineAt ?? (now+ExternalDnsCoordinator.Deadline<context.Binding.ScopeExpiresAt
            ? now+ExternalDnsCoordinator.Deadline : context.Binding.ScopeExpiresAt);
        await using var start=new NpgsqlCommand("""
            update external_execution set state='running',job_id=@job,lease_token=@token,started_at=@started,deadline_at=@deadline
            where organization_id=@org and run_id=@run;
            update external_run set state='running' where organization_id=@org and id=@run
            """,scope.Connection,scope.Transaction);
        ExternalExecutionData.Bind(start,scope,runId); start.Parameters.AddWithValue("job",lease.JobId);
        start.Parameters.AddWithValue("token",lease.Token); start.Parameters.AddWithValue("started",started); start.Parameters.AddWithValue("deadline",deadline);
        await start.ExecuteNonQueryAsync(ct);
        if (context.Execution.LeaseToken!=lease.Token)
            AuditLog.System(scope,"external.managed_started","external_run",runId.ToString("D"),lease.JobId.ToString("D"));
        return context with { Execution=(await ExternalExecutionData.FindAsync(scope,runId,ct))! };
    }

    internal static async Task<ExternalManagedContext> LockAsync(DbScope scope,JobLease lease,Guid runId,
        ExternalManagedRegistry registry,TimeProvider clock,bool requireClaim,CancellationToken ct)
    {
        await HoldAsync(scope,lease,runId,clock.GetUtcNow(),ct);
        if ((await OrganizationLifecycle.LockAsync(scope,ct))?.Status!="active") throw new ExternalValidationException("organization_inactive");
        ExternalRunRecord run;
        await using (var command=ExternalIntake.Command(scope,runId,true))
        await using (var reader=await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct)) throw new ExternalValidationException("run_not_found");
            run=ExternalIntake.Read(reader);
        }
        if (run.ExecutionMode!="managed" || run.State is not ("queued" or "running")) throw new ExternalValidationException("execution_inactive");
        var binding=await ExternalIntake.LoadBindingAsync(scope,run.ScopeId,run.ScopeRevision,run.Id,run.CreatedAt,clock.GetUtcNow(),ct);
        var approval=registry.Require(binding);
        var execution=await ExternalExecutionData.FindAsync(scope,runId,ct,true) ?? throw new ExternalValidationException("execution_inactive");
        if (execution.CancelRequestedAt is not null) throw new ExternalValidationException("execution_cancelled");
        if (execution.State is not ("queued" or "running") || execution.ApprovalSha256!=ExternalManagedRegistry.Hash(approval))
            throw new ExternalValidationException("approval_removed");
        var now=clock.GetUtcNow();
        await HoldAsync(scope,lease,runId,now,ct);
        if (now<binding.EarliestStartedAt || now>=binding.ScopeExpiresAt) throw new ExternalValidationException("scope_inactive");
        if (execution.DeadlineAt<=now || execution.StartedAt>now) throw new ExternalValidationException("execution_deadline");
        if (execution.JobId is not null && (execution.JobId!=lease.JobId || execution.LeaseToken>lease.Token)
            || requireClaim && (execution.State!="running" || execution.JobId!=lease.JobId || execution.LeaseToken!=lease.Token))
            throw new JobLeaseLostException();
        var asset=await ExternalAssets.FindAsync(scope,binding.AssetId,ct) ?? throw new ExternalValidationException("scope_inactive");
        if (binding.Adapter=="checkdmarc" && asset.Target.Kind!="domain"
            || binding.Adapter=="ssh-audit" && asset.Target.Service!="ssh"
            || binding.Adapter=="testssl" && asset.Target.Service is not ("https" or "tls" or "smtp_starttls" or "imap_starttls")
            || binding.Adapter=="nuclei" && asset.Target.Service is not ("http" or "https"))
            throw new ExternalValidationException("invalid_target");
        return new(run,binding,approval,execution,asset.Target.Host) { Target=asset.Target };
    }

    internal static async Task HoldAsync(DbScope scope,JobLease lease,Guid runId,DateTimeOffset now,CancellationToken ct)
    {
        if (scope.OrganizationId!=lease.OrganizationId || lease.Type!=JobType || lease.InputId!=runId.ToString("D")
            || lease.PeriodKey is not null || !await lease.HoldActiveAsync(scope,now,ct)) throw new JobLeaseLostException();
    }
}
