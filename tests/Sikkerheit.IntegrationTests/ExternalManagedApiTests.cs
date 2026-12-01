using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalManagedApiTests(PostgresFixture postgres)
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;
    private static object Body(ExternalApiFixture f,Guid run)=>new { id=run,scopeId=f.Scope,scopeRevision=1 };
    private static Task<StaffClient.Answer> Queue(ExternalApiFixture f,Guid run)=>f.Technician.PostAsync(f.Path+"/managed-runs",Body(f,run),"ExternalRun");
    private static Task<bool> Run(ExternalApiFixture f)=>f.Factory.Services.GetRequiredService<JobRunner>().RunOnceAsync(Ct);

    [Fact]
    public async Task Disabled_by_default_does_not_approve_a_user_created_profile_or_queue_a_job()
    {
        await using var f=await ExternalApiFixture.CreateAsync(postgres);
        var profiles=await f.Admin.GetAsync(f.Path+"/managed-profiles","ExternalManagedCapabilities");
        Assert.False(profiles.Body.GetProperty("enabled").GetBoolean());Assert.Empty(profiles.Body.GetProperty("profiles").EnumerateArray());
        Assert.Equal(HttpStatusCode.UnprocessableEntity,(await Queue(f,Guid.NewGuid())).Status);
        Assert.Equal(HttpStatusCode.NotFound,(await f.Admin.GetAsync(f.Path+$"/runs/{f.Run}/execution")).Status);
    }

    [Fact]
    public async Task Technician_request_reaches_signed_worker_receipt_without_a_tenant_and_replay_does_not_execute_again()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var profiles=await f.Admin.GetAsync(f.Path+"/managed-profiles","ExternalManagedCapabilities");
        Assert.True(profiles.Body.GetProperty("enabled").GetBoolean());Assert.Single(profiles.Body.GetProperty("profiles").EnumerateArray());
        Assert.DoesNotContain("KeyFile",profiles.Body.GetRawText());Assert.DoesNotContain("SocketPath",profiles.Body.GetRawText());
        var id=Guid.NewGuid();var queued=await Queue(f,id);Assert.Equal(HttpStatusCode.Created,queued.Status);
        Assert.Equal("queued",queued.Body.GetProperty("state").GetString());Assert.Equal("managed",queued.Body.GetProperty("executionMode").GetString());
        Assert.True(await Run(f));
        var completed=await f.Technician.GetAsync(f.Path+$"/runs/{id}","ExternalRun");
        Assert.Equal("completed",completed.Body.GetProperty("state").GetString());Assert.Equal("managed_runner",completed.Body.GetProperty("sourceKind").GetString());
        var execution=await f.Admin.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal("completed",execution.Body.GetProperty("state").GetString());Assert.Equal(1,execution.Body.GetProperty("normalizations").GetInt32());
        Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);Assert.False(await Run(f));Assert.Equal(1,fake.Calls);
        var scopes=f.Factory.Services.GetRequiredService<DbScopes>();
        await using (var db=await scopes.OrganizationAsync(f.Org,Ct))
        {
            await using var stored=new NpgsqlCommand("select report::text from external_run where organization_id=@org and id=@id",db.Connection,db.Transaction);
            stored.Parameters.AddWithValue("org",f.Org);stored.Parameters.AddWithValue("id",id);
            using var report=System.Text.Json.JsonDocument.Parse((string)(await stored.ExecuteScalarAsync(Ct))!);
            var checks=report.RootElement.GetProperty("checks");
            Assert.True(checks[0].GetProperty("facts").GetProperty("authorization").GetProperty("complete").GetBoolean());
            Assert.Equal(100,checks[1].GetProperty("facts").GetProperty("legacyPercentage").GetProperty("value").GetInt32());
        }
        var audit=await f.AuditAsync();
        foreach(var action in new[] { "external.managed_queued","external.managed_run_create","external.managed_started","external.managed_report" })
            Assert.Single(audit,e=>e.GetProperty("action").GetString()==action);
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("binding")]
    [InlineData("qualification")]
    public async Task Invalid_runner_proof_is_terminal_without_managed_provenance(string fault)
    {
        var fake=new FakeExternalDns { Fault=fault };await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);Assert.True(await Run(f));
        var run=await f.Admin.GetAsync(f.Path+$"/runs/{id}","ExternalRun");Assert.Equal("failed",run.Body.GetProperty("state").GetString());
        Assert.Equal(System.Text.Json.JsonValueKind.Null,run.Body.GetProperty("sourceKind").ValueKind);
        var execution=await f.Admin.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal("normalizer_failed",execution.Body.GetProperty("reasonCode").GetString());Assert.False(await Run(f));
    }

    [Fact]
    public async Task Roles_csrf_and_foreign_run_ids_protect_managed_mutations()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var reader=await StaffClient.SignInAsync(f.Factory,"Reader");var id=Guid.NewGuid();
        Assert.Equal(HttpStatusCode.Forbidden,(await reader.PostAsync(f.Path+"/managed-runs",Body(f,id))).Status);
        Assert.Equal(HttpStatusCode.Forbidden,(await f.Technician.PostAsync(f.Path+"/managed-runs",Body(f,id),csrf:false)).Status);
        Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);
        Assert.Equal(HttpStatusCode.OK,(await reader.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution")).Status);
        Assert.Equal(HttpStatusCode.Forbidden,(await reader.SendAsync(HttpMethod.Post,f.Path+$"/runs/{id}/cancel",null,null)).Status);
        Assert.Equal(HttpStatusCode.NotFound,(await f.Technician.SendAsync(HttpMethod.Post,f.Path+$"/runs/{Guid.NewGuid()}/cancel",null,null)).Status);
        var other=await f.Admin.PostAsync("/api/v1/organizations",new { name="Other",timezone="Europe/Oslo",reportLanguage="nb" },"Organization");
        Assert.Equal(HttpStatusCode.NotFound,(await f.Admin.GetAsync($"/api/v1/organizations/{other.Body.GetProperty("id").GetGuid()}/external-checks/runs/{id}/execution")).Status);
    }

    [Fact]
    public async Task Queued_cancellation_is_idempotent_and_never_opens_a_session()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);
        var path=f.Path+$"/runs/{id}/cancel";
        var first=await f.Technician.SendAsync(HttpMethod.Post,path,null,"ExternalExecution");
        var second=await f.Technician.SendAsync(HttpMethod.Post,path,null,"ExternalExecution");
        Assert.Equal(first.Body.GetRawText(),second.Body.GetRawText());Assert.True(await Run(f));Assert.Equal(0,fake.Calls);
        var run=await f.Admin.GetAsync(f.Path+$"/runs/{id}","ExternalRun");Assert.Equal("cancelled",run.Body.GetProperty("state").GetString());
        Assert.Single(await f.AuditAsync(),e=>e.GetProperty("action").GetString()=="external.managed_cancel");
    }

    [Theory]
    [InlineData("cancel")]
    [InlineData("revoke")]
    public async Task Running_normalizer_is_interrupted_and_cannot_commit_after_cancellation_or_revocation(string action)
    {
        var fake=new FakeExternalDns { Block=true };await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);var work=Run(f);
        await fake.Started.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);
        var path=action=="cancel" ? f.Path+$"/runs/{id}/cancel" : f.Path+$"/scopes/{f.Scope}/revisions/1/revoke";
        Assert.Equal(HttpStatusCode.OK,(await f.Admin.SendAsync(HttpMethod.Post,path,null,null)).Status);
        await fake.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);Assert.True(await work.WaitAsync(TimeSpan.FromSeconds(5),Ct));
        var run=await f.Admin.GetAsync(f.Path+$"/runs/{id}","ExternalRun");Assert.Equal("cancelled",run.Body.GetProperty("state").GetString());
        Assert.Equal(System.Text.Json.JsonValueKind.Null,run.Body.GetProperty("sourceKind").ValueKind);
    }

    [Fact]
    public async Task Retained_job_identity_prevents_run_id_reuse_after_report_retention()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();Assert.Equal(HttpStatusCode.Created,(await Queue(f,id)).Status);Assert.True(await Run(f));
        var scopes=f.Factory.Services.GetRequiredService<DbScopes>();await using (var db=await scopes.OrganizationAsync(f.Org,Ct))
        {
            await using var delete=new NpgsqlCommand("delete from external_run where organization_id=@org and id=@id",db.Connection,db.Transaction);
            delete.Parameters.AddWithValue("org",f.Org);delete.Parameters.AddWithValue("id",id);await delete.ExecuteNonQueryAsync(Ct);await db.CommitAsync(Ct);
        }
        Assert.Equal(HttpStatusCode.Conflict,(await Queue(f,id)).Status);Assert.Equal(1,fake.Calls);
    }

    [Fact]
    public async Task Disabling_organization_interrupts_the_active_runner_and_keeps_provenance_null()
    {
        var fake=new FakeExternalDns { Block=true };await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();await Queue(f,id);var work=Run(f);await fake.Started.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);
        var disabled=await f.Admin.PostAsync(f.OrganizationPath+"/lifecycle",new { action="disable",reason="Synthetic test",idempotencyKey=Guid.NewGuid() });
        Assert.Equal(HttpStatusCode.OK,disabled.Status);await fake.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);Assert.True(await work);
        var execution=await f.Admin.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal("organization_inactive",execution.Body.GetProperty("reasonCode").GetString());
        var run=await f.Admin.GetAsync(f.Path+$"/runs/{id}","ExternalRun");Assert.Equal(System.Text.Json.JsonValueKind.Null,run.Body.GetProperty("sourceKind").ValueKind);
    }

    [Fact]
    public async Task Lost_lease_interrupts_the_session_and_reclaim_after_deadline_does_not_repeat_io()
    {
        var fake=new FakeExternalDns { Block=true };await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();await Queue(f,id);var work=Run(f);await fake.Started.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);
        var scopes=f.Factory.Services.GetRequiredService<DbScopes>();
        await using(var db=await scopes.PlatformAsync(Ct))
        {
            await using var change=new NpgsqlCommand("update job set lease_token=lease_token+1,lease_until=@now where organization_id=@org and type='external_dns'",db.Connection,db.Transaction);
            change.Parameters.AddWithValue("org",f.Org);change.Parameters.AddWithValue("now",f.Factory.Clock.GetUtcNow().AddSeconds(-1));
            await change.ExecuteNonQueryAsync(Ct);await db.CommitAsync(Ct);
        }
        await fake.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5),Ct);Assert.True(await work.WaitAsync(TimeSpan.FromSeconds(5),Ct));
        var uncommitted=await f.Admin.GetAsync(f.Path+$"/runs/{id}","ExternalRun");Assert.Equal("running",uncommitted.Body.GetProperty("state").GetString());
        Assert.Equal(System.Text.Json.JsonValueKind.Null,uncommitted.Body.GetProperty("sourceKind").ValueKind);
        f.Factory.Clock.Set(f.Factory.Clock.GetUtcNow().AddMinutes(2));Assert.True(await Run(f));Assert.Equal(1,fake.Calls);
        var execution=await f.Admin.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal("execution_deadline",execution.Body.GetProperty("reasonCode").GetString());
    }

    [Fact]
    public async Task Missing_private_key_is_a_bounded_failure_without_opening_any_network()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,factory=>
        {
            fake.Configure(factory);factory.Settings["ExternalChecks:Managed:AuthenticationKeyFile"]=Path.Combine(factory.SecurityLogDirectory,"absent.key");
            factory.ConfigureExtraServices=null;
        },true);
        var id=Guid.NewGuid();await Queue(f,id);Assert.True(await Run(f));
        var execution=await f.Admin.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal("failed",execution.Body.GetProperty("state").GetString());Assert.Equal("normalizer_failed",execution.Body.GetProperty("reasonCode").GetString());
        Assert.Equal(0,execution.Body.GetProperty("normalizations").GetInt32());Assert.Equal(0,fake.Calls);
    }

    [Fact]
    public async Task Cancellation_marker_cannot_be_cleared_and_completed_receipt_is_not_replaced()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var cancelled=Guid.NewGuid();await Queue(f,cancelled);
        await f.Technician.SendAsync(HttpMethod.Post,f.Path+$"/runs/{cancelled}/cancel",null,"ExternalExecution");
        var scopes=f.Factory.Services.GetRequiredService<DbScopes>();
        await using(var db=await scopes.OrganizationAsync(f.Org,Ct))
        {
            await using var clear=new NpgsqlCommand("update external_execution set cancel_requested_at=null,cancel_requested_by=null where run_id=@run",db.Connection,db.Transaction);
            clear.Parameters.AddWithValue("run",cancelled);Assert.Equal(PostgresErrorCodes.CheckViolation,(await Assert.ThrowsAsync<PostgresException>(()=>clear.ExecuteNonQueryAsync(Ct))).SqlState);
        }
        Assert.True(await Run(f));
        var completed=Guid.NewGuid();await Queue(f,completed);Assert.True(await Run(f));
        var before=await f.Admin.GetAsync(f.Path+$"/runs/{completed}","ExternalRun");
        var after=await f.Technician.SendAsync(HttpMethod.Post,f.Path+$"/runs/{completed}/cancel",null,"ExternalExecution");
        Assert.Equal("completed",after.Body.GetProperty("state").GetString());Assert.Equal(System.Text.Json.JsonValueKind.Null,after.Body.GetProperty("cancelRequestedAt").ValueKind);
        Assert.Equal(before.Body.GetRawText(),(await f.Admin.GetAsync(f.Path+$"/runs/{completed}","ExternalRun")).Body.GetRawText());
    }
}
