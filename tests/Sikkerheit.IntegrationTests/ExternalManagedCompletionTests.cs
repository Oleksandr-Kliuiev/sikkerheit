using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalManagedCompletionTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;

    [Fact]
    public async Task Authenticated_report_manifest_audit_and_job_completion_commit_atomically()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        var evidence=await f.EvidenceAsync(lease); var receipt=await f.CompleteAsync(lease,evidence);
        Assert.Equal("managed_runner",receipt.SourceKind); Assert.True(receipt.Coverage.Complete);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        var run=await ExternalIntake.FindAsync(db,f.Run,Ct); Assert.Equal("completed",run!.State); Assert.Equal("managed",run.ExecutionMode);
        var execution=await ExternalExecutionData.FindAsync(db,f.Run,Ct); Assert.Equal("completed",execution!.State); Assert.Equal(1,execution.Normalizations);
        await using var command=new NpgsqlCommand("select manifest::text,(select state from job where id=@job),(select count(*) from audit_event where action='external.managed_report') from external_execution where run_id=@run",db.Connection,db.Transaction);
        command.Parameters.AddWithValue("job",lease.JobId); command.Parameters.AddWithValue("run",f.Run);
        await using var r=await command.ExecuteReaderAsync(Ct); Assert.True(await r.ReadAsync(Ct)); using var manifest=JsonDocument.Parse(r.GetString(0));
        Assert.Equal(receipt.Digest,manifest.RootElement.GetProperty("digest").GetString());
        Assert.Equal(lease.Token,manifest.RootElement.GetProperty("token").GetInt64()); Assert.Equal("succeeded",r.GetString(1)); Assert.Equal(1L,r.GetInt64(2));
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("request")]
    [InlineData("image")]
    [InlineData("execution")]
    [InlineData("output")]
    [InlineData("facts")]
    [InlineData("qualification")]
    public async Task Forged_or_unbound_evidence_cannot_promote_a_managed_receipt(string attack)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        var evidence=await f.EvidenceAsync(lease,attack=="qualification" ? "qualification" : "managed");
        var item=evidence.Outputs[0]; var p=item.Proof;
        p=attack switch
        {
            "signature"=>p with { Signature=new string('0',64) },
            "request"=>p with { RequestSha256=new string('0',64) },
            "image"=>p with { ImageId="sha256:"+new string('0',64) },
            "execution"=>p with { ExecutionBinding=new string('0',64) },
            _=>p,
        };
        evidence=evidence with { Outputs=[item with { Proof=p }] };
        if (attack=="output") evidence=evidence with { Outputs=[evidence.Outputs[0] with { Output="{}"u8.ToArray() }] };
        if (attack=="facts")
        {
            var report=JsonNode.Parse(evidence.Report)!; report["checks"]![0]!["facts"]!["allAction"]="pass";
            evidence=evidence with { Report=Encoding.UTF8.GetBytes(report.ToJsonString()) };
        }
        await Assert.ThrowsAsync<ExternalValidationException>(()=>f.CompleteAsync(lease,evidence));
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct); var run=await ExternalIntake.FindAsync(db,f.Run,Ct);
        Assert.Equal("running",run!.State); Assert.Null(run.SourceKind); Assert.Null(run.ReportSha256);
        Assert.Equal("running",(await ExternalExecutionData.FindAsync(db,f.Run,Ct))!.State);
    }

    [Fact]
    public async Task A_valid_receipt_from_the_previous_lease_is_rejected_by_the_new_owner()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var first=await f.ClaimAsync(); await f.BeginAsync(first);
        var evidence=await f.EvidenceAsync(first); var second=await f.ClaimAsync(); await f.BeginAsync(second);
        await Assert.ThrowsAsync<JobLeaseLostException>(()=>f.CompleteAsync(first,evidence));
        Assert.Equal("managed_evidence_invalid",(await Assert.ThrowsAsync<ExternalValidationException>(()=>f.CompleteAsync(second,evidence))).Code);
    }

    [Theory]
    [InlineData("scope")]
    [InlineData("organization")]
    [InlineData("approval")]
    public async Task Final_transaction_rechecks_authority_after_the_result_arrived(string change)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        var evidence=await f.EvidenceAsync(lease);
        if (change=="scope") await f.ExecuteAsync("update external_scope set quarantined_at=@now where id=@scope");
        if (change=="organization") await f.ExecuteAsync("update organization set status='disabled' where id=@org");
        await Assert.ThrowsAsync<ExternalValidationException>(()=>f.CompleteAsync(lease,evidence,change=="approval" ? new([]) : null));
        await f.CloseAsync(lease,reason:change=="organization" ? "organization_inactive" : change=="approval" ? "approval_removed" : "scope_inactive");
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct); var run=await ExternalIntake.FindAsync(db,f.Run,Ct);
        Assert.Equal("cancelled",run!.State); Assert.Null(run.SourceKind); Assert.Null(run.ReceivedAt); Assert.NotNull(run.CompletedAt);
    }

    [Theory]
    [InlineData("run")]
    [InlineData("execution")]
    [InlineData("budget")]
    public async Task Database_rejects_receipt_replacement_terminal_reopening_and_budget_reset(string attack)
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.CompleteAsync(lease,await f.EvidenceAsync(lease));
        var sql=attack switch
        {
            "run"=>"update external_run set report_sha256=repeat('0',64) where id=@run",
            "execution"=>"update external_execution set state='running',finished_at=null where run_id=@run",
            _=>"update external_budget set used=used-1 where organization_id=@org",
        };
        Assert.Equal(PostgresErrorCodes.CheckViolation,(await Assert.ThrowsAsync<PostgresException>(()=>f.ExecuteAsync(sql))).SqlState);
    }

    [Fact]
    public async Task Managed_rows_export_and_delete_with_the_external_owner()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.CompleteAsync(lease,await f.EvidenceAsync(lease));
        var rows=new Dictionary<string,byte[]>(StringComparer.Ordinal);
        await using var db=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await ExternalData.ExportAsync(db,(table,bytes,_)=>{ rows.Add(table,bytes); return Task.CompletedTask; },Ct);
        Assert.Equal(7,rows.Count); Assert.Empty(rows["external_schedule"]);
        using var execution=JsonDocument.Parse(rows["external_execution"]);
        Assert.Equal(f.Org,execution.RootElement.GetProperty("organization_id").GetGuid());
        Assert.Equal("completed",execution.RootElement.GetProperty("state").GetString());
        Assert.Contains("\"used\"",Encoding.UTF8.GetString(rows["external_budget"]));
        await ExternalData.DeleteOrganizationDataAsync(db,Ct); await db.CommitAsync(Ct);
        await using var verify=await f.Scopes.OrganizationAsync(f.Org,Ct);
        await using var count=new NpgsqlCommand("select (select count(*) from external_execution)+(select count(*) from external_budget)+(select count(*) from external_run)",verify.Connection,verify.Transaction);
        Assert.Equal(0L,await count.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task Retention_keeps_exact_cutoff_and_cascades_execution_only_with_its_run()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync(); var lease=await f.ClaimAsync(); await f.BeginAsync(lease);
        await f.CloseAsync(lease); var created=f.Clock.GetUtcNow();
        await using (var at=await f.Scopes.OrganizationAsync(f.Org,Ct))
        {
            var cuts=new RetentionCuts(created.AddDays(90),created,created.AddMonths(-9));
            Assert.Equal(0,await ExternalData.PurgeRunsAsync(at,cuts,Ct)); Assert.Equal(0,await ExternalData.PurgeBudgetsAsync(at,cuts,Ct));
            Assert.NotNull(await ExternalExecutionData.FindAsync(at,f.Run,Ct)); await at.CommitAsync(Ct);
        }
        await using var after=await f.Scopes.OrganizationAsync(f.Org,Ct);
        var later=new RetentionCuts(created.AddDays(90).AddTicks(10),created.AddTicks(10),created.AddMonths(-9));
        Assert.Equal(1,await ExternalData.PurgeRunsAsync(after,later,Ct)); Assert.Equal(1,await ExternalData.PurgeBudgetsAsync(after,later,Ct));
        Assert.Null(await ExternalExecutionData.FindAsync(after,f.Run,Ct)); Assert.NotNull(await ExternalScopes.FindAsync(after,f.Scope,1,Ct));
        await after.CommitAsync(Ct);
    }
}
