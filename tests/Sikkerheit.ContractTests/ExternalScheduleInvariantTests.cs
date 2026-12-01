using System.Net;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class ExternalScheduleInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-296")]
    public async Task Concurrent_ticks_cannot_replay_the_same_probe_and_disabled_intent_cannot_start_another()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        var row = await f.CreateScheduleAsync(); var id = row.GetProperty("id").GetGuid();
        await Task.WhenAll(f.TickAsync(), f.TickAsync());
        Assert.Equal(1L, await f.CountAsync("external_execution"));
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Admin.SendAsync(HttpMethod.Post,
            f.Api.Path + $"/schedules/{id}/disable", null, "ExternalSchedule")).Status);
        Assert.True(await f.WorkAsync()); Assert.Equal(1, f.Runner.Calls);
        f.Api.Factory.Clock.Freeze(f.Now.AddDays(1)); await f.TickAsync();
        Assert.Equal(1L, await f.CountAsync("external_execution")); Assert.False(await f.WorkAsync()); Assert.Equal(1, f.Runner.Calls);
    }

    [Fact]
    [Invariant("INV-296")]
    public async Task Quarantined_recurring_intent_cannot_start_network_work_after_restore()
    {
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres);
        await f.CreateScheduleAsync();
        await f.ExecuteAsync("update external_schedule set quarantined_at=@now");
        await f.TickAsync(); Assert.Equal(0L, await f.CountAsync("external_execution"));
        Assert.False(await f.WorkAsync()); Assert.Equal(0, f.Runner.Calls);
    }
}

[Enforcement("db_rls")]
public sealed class ExternalScheduleRlsInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-287")]
    public async Task Foreign_schedule_is_invisible_and_cannot_be_inserted_from_another_scope()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var f = await ExternalScheduleFixture.CreateAsync(postgres); await f.CreateScheduleAsync();
        await using var db = await f.Scopes.OrganizationAsync(Guid.NewGuid(), ct);
        await using var count = new NpgsqlCommand("select count(*) from external_schedule", db.Connection, db.Transaction);
        Assert.Equal(0L, await count.ExecuteScalarAsync(ct));
        await using var attack = new NpgsqlCommand("""
            insert into external_schedule(organization_id,id,scope_id,scope_revision,cadence,first_due_at,next_due_at,created_at,created_by)
            values (@org,@id,@scope,1,'daily',@now,@now,@now,@actor)
            """, db.Connection, db.Transaction);
        attack.Parameters.AddWithValue("org", f.Api.Org); attack.Parameters.AddWithValue("id", Guid.NewGuid());
        attack.Parameters.AddWithValue("scope", f.Scope); attack.Parameters.AddWithValue("now", f.Now);
        attack.Parameters.AddWithValue("actor", f.Api.Admin.EntraUserId);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => attack.ExecuteNonQueryAsync(ct))).SqlState);
    }
}
