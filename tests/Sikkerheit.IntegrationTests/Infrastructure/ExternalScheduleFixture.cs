using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Recurring synthetic DNS checks: real HTTP/PostgreSQL/queue, synthetic signed scanner only.</summary>
public sealed class ExternalScheduleFixture : IAsyncDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    public required ExternalApiFixture Api { get; init; }
    public required FakeExternalDns Runner { get; init; }
    public Guid Scope { get; private set; }
    public DbScopes Scopes => Api.Factory.Services.GetRequiredService<DbScopes>();
    public DateTimeOffset Now => Api.Factory.Clock.GetUtcNow();

    public static async Task<ExternalScheduleFixture> CreateAsync(PostgresFixture postgres)
    {
        var runner = new FakeExternalDns();
        var api = await ExternalApiFixture.CreateAsync(postgres, runner.Configure, true);
        api.Factory.Clock.Freeze(DateTimeOffset.Parse("2026-10-29T12:00:00Z"));
        var f = new ExternalScheduleFixture { Api = api, Runner = runner };
        f.Scope = await f.NewScopeAsync(); return f;
    }

    public async Task<Guid> NewScopeAsync()
    {
        var result = await Api.Admin.PostAsync(Api.Path + "/scopes", new { idempotencyKey = Guid.NewGuid(),
            assetId = Api.Asset, assetRevision = 1, profileId = Api.Profile, profileRevision = 1,
            authorizedFrom = UtcTimeConverter.Format(Now), expiresAt = UtcTimeConverter.Format(Now.AddDays(30)),
            authorityReference = "synthetic-recurrence" }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, result.Status); return result.Body.GetProperty("id").GetGuid();
    }

    public object Body(Guid? key = null, string cadence = "daily", DateTimeOffset? first = null, Guid? scope = null) => new
    { idempotencyKey = key ?? Guid.NewGuid(), scopeId = scope ?? Scope, scopeRevision = 1, cadence, firstDueAt = UtcTimeConverter.Format(first ?? Now) };

    public async Task<JsonElement> CreateScheduleAsync(string cadence = "daily", DateTimeOffset? first = null, Guid? scope = null)
    {
        var result = await Api.Admin.PostAsync(Api.Path + "/schedules", Body(cadence: cadence, first: first, scope: scope), "ExternalSchedule");
        Assert.Equal(HttpStatusCode.Created, result.Status); return result.Body;
    }

    public async Task<JsonElement> GetAsync(Guid id)
    {
        var admin = await StaffClient.SignInAsync(Api.Factory, "Admin");
        var result = await admin.GetAsync(Api.Path + $"/schedules/{id}", "ExternalSchedule");
        Assert.Equal(HttpStatusCode.OK, result.Status); return result.Body;
    }

    public Task TickAsync() => Api.Factory.Services.GetRequiredService<ExternalScheduleDispatcher>().DispatchAsync(Api.Org, Ct);
    public Task<bool> WorkAsync() => Api.Factory.Services.GetRequiredService<JobRunner>().RunOnceAsync(Ct);

    public async Task<long> CountAsync(string table)
    {
        await using var db = await Scopes.OrganizationAsync(Api.Org, Ct);
        await using var command = new NpgsqlCommand($"select count(*) from {table}", db.Connection, db.Transaction);
        return (long)(await command.ExecuteScalarAsync(Ct))!;
    }

    public async Task ExecuteAsync(string sql)
    {
        await using var db = await Scopes.OrganizationAsync(Api.Org, Ct);
        await using var command = new NpgsqlCommand(sql, db.Connection, db.Transaction);
        command.Parameters.AddWithValue("org", Api.Org); command.Parameters.AddWithValue("scope", Scope);
        command.Parameters.AddWithValue("now", Now); command.Parameters.AddWithValue("actor", Api.Admin.EntraUserId);
        await command.ExecuteNonQueryAsync(Ct); await db.CommitAsync(Ct);
    }

    public ValueTask DisposeAsync() => Api.DisposeAsync();
}
