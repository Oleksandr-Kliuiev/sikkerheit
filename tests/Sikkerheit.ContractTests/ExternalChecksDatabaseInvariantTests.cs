using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("db_rls")]
public sealed class ExternalChecksDatabaseInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-287")]
    public async Task Managed_execution_and_budget_rows_are_also_hidden_and_write_scoped()
    {
        await using var f=await ExternalManagedFixture.CreateAsync(postgres); await f.QueueAsync();
        var ct=TestContext.Current.CancellationToken;
        await using var db=await f.Scopes.OrganizationAsync(Guid.NewGuid(),ct);
        Assert.Null(await ExternalExecutionData.FindAsync(db,f.Run,ct));
        await using var count=new NpgsqlCommand("select (select count(*) from external_execution)+(select count(*) from external_budget)",db.Connection,db.Transaction);
        Assert.Equal(0L,await count.ExecuteScalarAsync(ct));
        await using var attack=new NpgsqlCommand("insert into external_budget(organization_id,window_start,operation,used) values (@org,@now,'dns',1)",db.Connection,db.Transaction);
        attack.Parameters.AddWithValue("org",f.Org); attack.Parameters.AddWithValue("now",f.Clock.GetUtcNow());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege,(await Assert.ThrowsAsync<PostgresException>(()=>attack.ExecuteNonQueryAsync(ct))).SqlState);
    }

    [Fact]
    [Invariant("INV-287")]
    public async Task Foreign_external_rows_are_invisible_and_cannot_be_inserted()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var other = await f.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        var ct = TestContext.Current.CancellationToken;
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using var db = await scopes.OrganizationAsync(other.Body.GetProperty("id").GetGuid(), ct);
        Assert.Null(await ExternalAssets.FindAsync(db, f.Asset, ct));
        Assert.Null(await ExternalProfiles.FindAsync(db, f.Profile, 1, ct));
        Assert.Null(await ExternalScopes.FindAsync(db, f.Scope, 1, ct));
        Assert.Null(await ExternalIntake.FindAsync(db, f.Run, ct));
        await using var count = new NpgsqlCommand("""
            select (select count(*) from external_asset)+(select count(*) from external_profile)
                 +(select count(*) from external_scope)+(select count(*) from external_run)
            """, db.Connection, db.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(ct));
        await using var attack = new NpgsqlCommand("""
            insert into external_run(organization_id,id,scope_id,scope_revision,created_at,requested_by,state)
            values (@org,@id,@scope,1,now(),@actor,'awaiting_report')
            """, db.Connection, db.Transaction);
        attack.Parameters.AddWithValue("org", f.Org); attack.Parameters.AddWithValue("id", Guid.NewGuid());
        attack.Parameters.AddWithValue("scope", f.Scope); attack.Parameters.AddWithValue("actor", f.Admin.EntraUserId);
        var error = await Assert.ThrowsAsync<PostgresException>(() => attack.ExecuteNonQueryAsync(ct));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
    }
}
