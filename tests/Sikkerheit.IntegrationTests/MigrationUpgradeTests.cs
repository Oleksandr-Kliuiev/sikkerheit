using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Upgrade the populated pre-0003 schema, rather than testing new databases only.</summary>
public sealed class MigrationUpgradeTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly SchemaMigrator Migrator = new(NullLogger<SchemaMigrator>.Instance);

    [Fact]
    public async Task Adding_kind_preserves_a_preexisting_ready_report_and_allows_a_monday_month_beside_it()
    {
        var (app, owner, org, _, _) = await HistoricalAsync();
        await OwnerSqlAsync(owner, $$"""
            begin;
            select app.set_scope('{{org}}');
            insert into report (organization_id,id,period_start,period_end,timezone,language,format,state,
                                blob_key,snapshot,created_at)
            values ('{{org}}','00000000-0000-4000-8000-000000000099','2027-01-31T23:00:00Z','2027-02-07T23:00:00Z',
                    'Europe/Oslo','nb','html','ready','preserved.html',
                    '{"snapshotVersion":2,"preserved":"before-kind"}'::jsonb,'2027-03-01T09:00:00Z');
            commit;
            """);
        await Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct);
        await using var source = NpgsqlDataSource.Create(app);
        await using (var scope = await new DbScopes(source).OrganizationAsync(org, Ct))
        {
            var row = await scope.Db.Reports.SingleAsync(Ct);
            Assert.Equal("weekly", row.Kind);
            Assert.Equal("ready", row.State);
            Assert.Equal("preserved.html", row.BlobKey);
            Assert.Equal("before-kind", JsonNode.Parse(row.Snapshot!)!["preserved"]!.GetValue<string>());
        }
        await OwnerSqlAsync(owner, $"""
            begin;
            select app.set_scope('{org}');
            insert into report (organization_id,id,kind,period_start,period_end,timezone,language,format,state,created_at)
            values ('{org}','00000000-0000-4000-8000-000000000100','monthly',
                    '2027-01-31T23:00:00Z','2027-02-28T23:00:00Z','Europe/Oslo','nb','html','queued','2027-03-01T09:00:00Z');
            commit;
            """);
        await using var final = await new DbScopes(source).OrganizationAsync(org, Ct);
        Assert.Equal(2, await final.Db.Reports.CountAsync(Ct));
        Assert.Equal(1, await final.Db.Reports.CountAsync(r => r.Kind == "weekly", Ct));
        // A pre-kind binary would see two rows for its old lookup; do not claim a blind binary downgrade is safe.
        Assert.Equal(2, await final.Db.Reports.CountAsync(r => r.Language == "nb"
            && r.PeriodStart == DateTimeOffset.Parse("2027-01-31T23:00:00Z"), Ct));
    }

    [Fact]
    public async Task Concurrent_upgrade_and_repeated_start_preserve_customer_data_versions_and_isolation()
    {
        var (app, owner, org, other, configuration) = await HistoricalAsync();
        await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct)));
        await Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct);
        await using var source = NpgsqlDataSource.Create(app);
        var scopes = new DbScopes(source);
        await using (var scope = await scopes.OrganizationAsync(org, Ct))
        {
            Assert.Equal("Upgrade pilot", (await scope.Db.Organizations.SingleAsync(Ct)).Name);
            var revision = await scope.Db.PolicyRevisions.SingleAsync(Ct);
            Assert.Equal(7, revision.Version);
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(configuration), JsonNode.Parse(revision.Configuration)));
            Assert.Equal(8, (await scope.Db.Organizations.SingleAsync(Ct)).NextPolicyVersion);
            Assert.Equal(0L, await ScalarAsync(scope, "select count(*) from policy_template_application"));
        }
        await using (var scope = await scopes.OrganizationAsync(other, Ct))
        {
            Assert.Empty(await scope.Db.PolicyRevisions.ToListAsync(Ct));
            Assert.Equal("Other pilot", (await scope.Db.Organizations.SingleAsync(Ct)).Name);
        }
        await using (var scope = await scopes.PlatformAsync(Ct))
        {
            Assert.Empty(await scope.Db.Organizations.ToListAsync(Ct));
            Assert.Equal((long)SchemaMigrator.Scripts().Count, await OwnerScalarAsync(owner, "select count(*) from schema_migrations"));
            Assert.Equal(0L, await ScalarAsync(scope, "select count(*) from graph_rate_window"));
            // The built-in Kjerne is the only template of a database nobody has used yet.
            Assert.Equal(1L, await ScalarAsync(scope, "select count(*) from policy_template_revision"));
        }
    }

    [Fact]
    public async Task Failed_migration_rolls_back_and_can_resume_without_reapplying_previous_steps()
    {
        var (app, owner, org, _, _) = await HistoricalAsync();
        // Simulate a deployment conflict after the first table of 0004 was created. 0003 must remain committed.
        await OwnerSqlAsync(owner, "create table policy_template_revision (conflict integer)");
        var error = await Assert.ThrowsAsync<PostgresException>(() => Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct));
        Assert.Equal(PostgresErrorCodes.DuplicateTable, error.SqlState);
        await using (var source = NpgsqlDataSource.Create(app))
        await using (var scope = await new DbScopes(source).PlatformAsync(Ct))
        {
            Assert.Equal(3L, await OwnerScalarAsync(owner, "select count(*) from schema_migrations"));
            Assert.Equal(DBNull.Value, await ScalarAsync(scope, "select to_regclass('policy_template')::text"));
        }
        await OwnerSqlAsync(owner, "drop table policy_template_revision");
        await Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct);
        await using var finalSource = NpgsqlDataSource.Create(app);
        await using var final = await new DbScopes(finalSource).OrganizationAsync(org, Ct);
        Assert.Equal(7, (await final.Db.PolicyRevisions.SingleAsync(Ct)).Version);
        Assert.Equal((long)SchemaMigrator.Scripts().Count, await OwnerScalarAsync(owner, "select count(*) from schema_migrations"));
    }

    [Fact]
    public async Task Changed_historical_checksum_blocks_upgrade_before_new_tables_are_created()
    {
        var (_, owner, _, _, _) = await HistoricalAsync();
        await OwnerSqlAsync(owner, "update schema_migrations set sha256 = 'changed' where name like '0002%'");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Migrator.MigrateAsync(owner, PostgresFixture.AppRole, Ct));
        Assert.Contains("was changed", error.Message);
        await using var connection = new NpgsqlConnection(owner);
        await connection.OpenAsync(Ct);
        await using var read = new NpgsqlCommand("select to_regclass('graph_rate_window')::text", connection);
        Assert.Equal(DBNull.Value, await read.ExecuteScalarAsync(Ct));
    }

    private async Task<(string App, string Owner, Guid Org, Guid Other, string Configuration)> HistoricalAsync()
    {
        var app = await postgres.CreateUnmigratedDatabaseAsync();
        var owner = new NpgsqlConnectionStringBuilder(postgres.OwnerConnectionString)
        {
            Database = new NpgsqlConnectionStringBuilder(app).Database,
        }.ConnectionString;
        await OwnerSqlAsync(owner, "create table schema_migrations (name text primary key, sha256 text not null, applied_at timestamptz not null default now())");
        foreach (var (name, script) in SchemaMigrator.Scripts().Take(2))
        {
            await using var connection = new NpgsqlConnection(owner);
            await connection.OpenAsync(Ct);
            await using var transaction = await connection.BeginTransactionAsync(Ct);
            await using var command = new NpgsqlCommand(script.Replace("{{app_role}}", PostgresFixture.AppRole), connection, transaction);
            await command.ExecuteNonQueryAsync(Ct);
            await using var record = new NpgsqlCommand("insert into schema_migrations(name, sha256) values (@name, @hash)", connection, transaction);
            record.Parameters.AddWithValue("name", name);
            record.Parameters.AddWithValue("hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(script))));
            await record.ExecuteNonQueryAsync(Ct);
            await transaction.CommitAsync(Ct);
        }
        var configuration = new PolicyRules(new Sikkerheit.Contracts.ContractSchemas()).DefaultConfiguration;
        var org = Guid.NewGuid();
        var other = Guid.NewGuid();
        await using var source = NpgsqlDataSource.Create(app);
        var scopes = new DbScopes(source);
        foreach (var id in new[] { org, other })
        {
            await using var scope = await scopes.OrganizationAsync(id, Ct);
            // Raw SQL: the entity maps columns of later migrations that this historical schema does not have yet.
            await using (var insert = new NpgsqlCommand("""
                insert into organization (id, name, timezone, report_language, status, created_at, next_policy_version)
                values (@id, @name, 'Europe/Oslo', 'nb', 'active', now(), 8)
                """, scope.Connection, scope.Transaction))
            {
                insert.Parameters.AddWithValue("id", id);
                insert.Parameters.AddWithValue("name", id == org ? "Upgrade pilot" : "Other pilot");
                await insert.ExecuteNonQueryAsync(Ct);
            }
            if (id == org) scope.Db.PolicyRevisions.Add(new PolicyRevision { OrganizationId = id, Version = 7,
                Configuration = configuration, EffectiveFrom = DateTimeOffset.UtcNow, CreatedAt = DateTimeOffset.UtcNow, CreatedBy = Guid.NewGuid() });
            await scope.CommitAsync(Ct);
        }
        return (app, owner, org, other, configuration);
    }

    private static async Task<object?> ScalarAsync(DbScope scope, string sql)
    {
        await using var command = new NpgsqlCommand(sql, scope.Connection, scope.Transaction);
        return await command.ExecuteScalarAsync(Ct);
    }

    private static async Task<object?> OwnerScalarAsync(string owner, string sql)
    {
        await using var connection = new NpgsqlConnection(owner);
        await connection.OpenAsync(Ct);
        await using var command = new NpgsqlCommand(sql, connection);
        return await command.ExecuteScalarAsync(Ct);
    }

    private static async Task OwnerSqlAsync(string owner, string sql)
    {
        await using var connection = new NpgsqlConnection(owner);
        await connection.OpenAsync(Ct);
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync(Ct);
    }
}
