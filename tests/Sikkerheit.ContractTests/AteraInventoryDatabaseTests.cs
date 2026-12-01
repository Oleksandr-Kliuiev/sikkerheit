using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("db_rls")]
public sealed class AteraInventoryDatabaseTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-282")]
    public async Task Foreign_runs_are_invisible_and_unwritable_and_own_runs_export_purge_delete()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        var other = await host.OrganizationAsync("Other");
        var now = host.Clock.GetUtcNow();
        await using (var own = await host.Scopes.OrganizationAsync(org, ct))
        {
            Assert.True(await AteraInventoryStore.ClaimAsync(own, Guid.NewGuid(), "old", now.AddDays(-91), ct));
            Assert.True(await AteraInventoryStore.ClaimAsync(own, Guid.NewGuid(), "current", now, ct));
            await own.CommitAsync(ct);
        }
        await using (var foreign = await host.Scopes.OrganizationAsync(other, ct))
        {
            Assert.Equal(0L, await AteraInventoryWorkerTests.Scalar(foreign, "select count(*) from atera_inventory_run"));
            await using var write = new NpgsqlCommand("insert into atera_inventory_run(organization_id,id,period_key,started_at,state) values (@org,@id,'attack',now(),'collecting')", foreign.Connection, foreign.Transaction);
            write.Parameters.AddWithValue("org", org); write.Parameters.AddWithValue("id", Guid.NewGuid());
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => write.ExecuteNonQueryAsync(ct))).SqlState);
        }
        await using var db = await host.Scopes.OrganizationAsync(org, ct);
        var exported = new Dictionary<string, int>();
        await AgentData.ExportAsync(db, (table, _, count) => { exported[table] = count; return Task.CompletedTask; }, ct);
        Assert.Equal(2, exported["atera_inventory_run"]);
        Assert.Equal(1, await AgentData.PurgeAteraInventoryAsync(db, new RetentionCuts(now, now.AddDays(-90), now.AddMonths(-12)), ct));
        Assert.Equal(1L, await AteraInventoryWorkerTests.Scalar(db, "select count(*) from atera_inventory_run"));
        await AgentData.DeleteOrganizationDataAsync(db, ct);
        Assert.Equal(0L, await AteraInventoryWorkerTests.Scalar(db, "select count(*) from atera_inventory_run"));
    }
}
