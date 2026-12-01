using System.Net;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class ExternalDispatchAdmissionInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-291")]
    public async Task Third_instance_cannot_exceed_the_shared_external_limit()
    {
        var ct=TestContext.Current.CancellationToken;await using var source=NpgsqlDataSource.Create(await postgres.CreateDatabaseAsync());var scopes=new DbScopes(source);
        for(var i=0;i<3;i++)
        {
            await using var db=await scopes.PlatformAsync(ct);
            await JobQueue.EnqueueAsync(db,"external_dns",Guid.NewGuid(),Guid.NewGuid().ToString("D"),null,DateTimeOffset.UtcNow,ct);await db.CommitAsync(ct);
        }
        var options=new JobExecutionOptions { ExternalConcurrency=2 };
        Assert.NotNull(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"one",options,"external",ct));
        Assert.NotNull(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"two",options,"external",ct));
        Assert.Null(await JobClaims.CaptureAsync(scopes,TimeProvider.System,"three",options,"external",ct));
    }
}

[Enforcement("portal_api")]
public sealed class ExternalDispatchCancellationInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-292")]
    public async Task Reader_cannot_request_managed_cancellation()
    {
        var fake=new FakeExternalDns();await using var f=await ExternalApiFixture.CreateAsync(postgres,fake.Configure,true);
        var id=Guid.NewGuid();Assert.Equal(HttpStatusCode.Created,(await f.Technician.PostAsync(f.Path+"/managed-runs",new { id,scopeId=f.Scope,scopeRevision=1 },"ExternalRun")).Status);
        var reader=await StaffClient.SignInAsync(f.Factory,"Reader");
        var rejected=await reader.SendAsync(HttpMethod.Post,f.Path+$"/runs/{id}/cancel",null,null);
        Assert.Equal(HttpStatusCode.Forbidden,rejected.Status);Assert.Equal("forbidden",rejected.Code);
        var state=await reader.GetAsync(f.Path+$"/runs/{id}/execution","ExternalExecution");
        Assert.Equal(System.Text.Json.JsonValueKind.Null,state.Body.GetProperty("cancelRequestedAt").ValueKind);
    }
}
