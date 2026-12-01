using System.Runtime.ExceptionServices;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;

namespace Sikkerheit.Host.ExternalChecks;

public sealed class ExternalDnsJob(DbScopes scopes,ExternalManagedRegistry registry,IExternalDnsSessionFactory sessions,
    IExternalDnsNetwork network,TimeProvider clock,IExternalTransportSessionFactory transports,
    IExternalTransportResolver resolver,IExternalTransportBrokerFactory brokers) : IJobHandler
{
    public string Type=>ExternalManagedRuns.JobType;

    public async Task ExecuteAsync(JobLease lease,CancellationToken ct)
    {
        if (lease.OrganizationId is not { } org || !Guid.TryParseExact(lease.InputId,"D",out var runId) || runId==Guid.Empty)
            throw new InvalidOperationException("invalid_external_job");
        try
        {
            ExternalManagedContext context;
            await using (var start=await scopes.OrganizationAsync(org,ct))
            {
                await ExternalManagedRuns.HoldAsync(start,lease,runId,clock.GetUtcNow(),ct);
                var run=await ExternalIntake.FindAsync(start,runId,ct);
                if (run is null || run.ExecutionMode=="managed" && run.State is not ("queued" or "running"))
                {
                    await lease.CompleteAsync(start,ct);await start.CommitAsync(ct);return;
                }
                context=await ExternalManagedRuns.LockAsync(start,lease,runId,registry,clock,requireClaim:false,ct);
                if(context.Binding.Adapter=="checkdmarc") context=await ExternalManagedRuns.BeginAsync(start,lease,runId,registry,clock,ct);
                await start.CommitAsync(ct);
            }
            var authority=new ExternalPersistentAuthority(scopes,lease,runId,registry,clock);
            if(context.Binding.Adapter=="checkdmarc")
            {
                using var session=sessions.Open(context.Approval,ExternalManagedEvidence.Binding(context,lease));
                var collected=await CollectAsync(context,session,authority,ct);
                await using var final=await scopes.OrganizationAsync(org,ct);
                await session.CompleteAsync(final,lease,runId,registry,collected.Report,clock,ct);
                await final.CommitAsync(ct);
            }
            else await TransportAsync(context,lease,authority,ct);
        }
        catch (JobLeaseLostException) { throw; }
        catch (OperationCanceledException) when(ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { await StopAsync(lease,runId,"failed","execution_deadline",ct); }
        catch (ExternalValidationException error)
        {
            var (state,reason)=error.Code switch
            {
                "scope_inactive" or "organization_inactive" or "approval_removed"=>("cancelled",error.Code),
                "execution_cancelled" or "execution_inactive"=>("cancelled","cancelled"),
                "execution_budget" or "execution_deadline"=>("failed",error.Code),
                _=>("failed","normalizer_failed"),
            };
            await StopAsync(lease,runId,state,reason,ct);
        }
    }

    private async Task TransportAsync(ExternalManagedContext context,JobLease lease,IExternalDnsAuthority monitoringAuthority,CancellationToken ct)
    {
        using var session=transports.Open(context.Approval,ExternalTransportAdmission.Binding(context,lease));
        try
        {
            if(!await session.AdmitAsync(ct))
            {
                await using var waiting=await scopes.OrganizationAsync(context.Binding.OrganizationId,ct);
                await ExternalManagedRuns.LockAsync(waiting,lease,context.Run.Id,registry,clock,requireClaim:false,ct);
                await lease.DeferAsync(waiting,clock.GetUtcNow(),TimeSpan.FromSeconds(2),ct);
                await waiting.CommitAsync(ct);
                throw new JobDeferredException(lease.JobId,lease.Token);
            }
            await using(var beginning=await scopes.OrganizationAsync(context.Binding.OrganizationId,ct))
            {
                context=await ExternalManagedRuns.BeginAsync(beginning,lease,context.Run.Id,registry,clock,ct);
                await beginning.CommitAsync(ct);
            }
            await CollectTransportAsync(context,lease,monitoringAuthority,session,ct);
        }
        finally { await session.CancelAsync(); }
    }

    private async Task CollectTransportAsync(ExternalManagedContext context,JobLease lease,IExternalDnsAuthority monitoringAuthority,
        ExternalTransportSession session,CancellationToken ct)
    {
        var deadline=context.Execution.DeadlineAt!.Value;
        var remaining=deadline-clock.GetUtcNow();if(remaining<=TimeSpan.Zero) throw new ExternalValidationException("execution_deadline");
        using var execution=CancellationTokenSource.CreateLinkedTokenSource(ct);execution.CancelAfter(remaining);
        using var monitoring=CancellationTokenSource.CreateLinkedTokenSource(ct);
        var monitor=MonitorAsync(monitoringAuthority,execution,monitoring.Token);
        Exception? error=null;
        try
        {
            await monitoringAuthority.AssertActiveAsync(execution.Token);
            var pins=await resolver.ResolveAsync(context.Target,execution.Token);
            ExternalNetwork.PinPublicAddresses(pins);
            var authority=new ExternalPersistentTransportAuthority(scopes,lease,context.Run.Id,registry,clock);
            await using var broker=brokers.Open(pins[0],context.Target.Port!.Value,authority,deadline,execution.Token);
            await broker.StartAsync(execution.Token);
            await monitoringAuthority.ReserveAsync("normalize","round:1",execution.Token);
            var started=clock.GetUtcNow();
            ReadOnlyMemory<byte> raw;
            try
            {
                raw=await session.ExecuteAsync(new(context.Binding.Adapter,broker.SocketPath,context.Target.Host,
                    context.Target.Service!,context.Binding.ExpectedChecks)
                    { Port = context.Binding.Adapter=="nuclei" ? context.Target.Port : null },ExternalManagedEvidence.Binding(context,lease),deadline,execution.Token);
            }
            catch
            {
                await broker.DisposeAsync();
                if(broker.Failure is { } transportFailure) ExceptionDispatchInfo.Capture(transportFailure).Throw();
                throw;
            }
            await broker.DisposeAsync();
            if(broker.Failure is { } failure) ExceptionDispatchInfo.Capture(failure).Throw();
            await authority.AssertActiveAsync(execution.Token);
            var reply=ExternalTransportReply.Parse(raw,context.Binding);
            var report=reply.Report(context.Binding,started,clock.GetUtcNow());
            await using var final=await scopes.OrganizationAsync(context.Binding.OrganizationId,execution.Token);
            await session.CompleteAsync(final,lease,context.Run.Id,registry,report,clock,execution.Token);
            await final.CommitAsync(execution.Token);
        }
        catch(Exception failure) { error=failure; }
        finally { await monitoring.CancelAsync(); }
        var monitorError=await monitor;ct.ThrowIfCancellationRequested();
        if((monitorError ?? error) is { } failureToThrow) ExceptionDispatchInfo.Capture(failureToThrow).Throw();
    }

    private async Task<ExternalDnsCollected> CollectAsync(ExternalManagedContext context,ExternalDnsSession session,
        IExternalDnsAuthority authority,CancellationToken ct)
    {
        var remaining=context.Execution.DeadlineAt!.Value-clock.GetUtcNow();
        if (remaining<=TimeSpan.Zero) throw new ExternalValidationException("execution_deadline");
        using var execution=CancellationTokenSource.CreateLinkedTokenSource(ct);execution.CancelAfter(remaining);
        using var monitoring=CancellationTokenSource.CreateLinkedTokenSource(ct);
        var monitor=MonitorAsync(authority,execution,monitoring.Token);
        ExternalDnsCollected? collected=null;Exception? error=null;
        try
        {
            var binding=context.Binding with { ScopeExpiresAt=context.Execution.DeadlineAt.Value };
            collected=await new ExternalDnsCoordinator(session,network,clock).CollectAsync(binding,context.Domain,authority,execution.Token);
        }
        catch (Exception failure) { error=failure; }
        finally { await monitoring.CancelAsync(); }
        var monitorError=await monitor;
        ct.ThrowIfCancellationRequested();
        if ((monitorError ?? error) is { } failureToThrow) ExceptionDispatchInfo.Capture(failureToThrow).Throw();
        return collected!;
    }

    private async Task<Exception?> MonitorAsync(IExternalDnsAuthority authority,CancellationTokenSource execution,CancellationToken stop)
    {
        try
        {
            while(true)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500),clock,stop);
                await authority.AssertActiveAsync(stop);
            }
        }
        catch (OperationCanceledException) when(stop.IsCancellationRequested) { return null; }
        catch (Exception failure) { await execution.CancelAsync();return failure; }
    }

    private async Task StopAsync(JobLease lease,Guid runId,string state,string reason,CancellationToken ct)
    {
        await using var scope=await scopes.OrganizationAsync(lease.OrganizationId!.Value,ct);
        await ExternalManagedCompletion.CloseWithoutEvidenceAsync(scope,lease,runId,state,reason,clock,ct);
        await scope.CommitAsync(ct);
    }
}
