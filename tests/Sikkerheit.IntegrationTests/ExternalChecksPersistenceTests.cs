using System.Text;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalChecksPersistenceTests(PostgresFixture postgres)
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-29T08:00:00Z");
    private readonly CancellationToken ct = TestContext.Current.CancellationToken;
    private readonly DbScopes scopes = new(postgres.AppDataSource);
    private sealed record Setup(Guid Org, Guid Asset, Guid Profile, Guid Scope, Guid Run);

    private async Task<Setup> Seed()
    {
        var s = new Setup(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var actor = Guid.NewGuid();
        await using var scope = await scopes.OrganizationAsync(s.Org, ct);
        scope.Db.Organizations.Add(new Organization
        {
            Id = s.Org, Name = "External test", Timezone = "Europe/Oslo", ReportLanguage = "nb",
            Status = "active", CreatedAt = Now,
        });
        await scope.Db.SaveChangesAsync(ct);
        await ExternalAssets.CreateAsync(scope, s.Asset, ExternalTarget.Create("domain", "EXAMPLE.TEST.", null, null), actor, Now, ct);
        await ExternalProfiles.CreateAsync(scope, new ExternalProfileRecord(s.Profile, 1, "checkdmarc", "6.0.4",
            new string('a', 64), "sha256:" + new string('b', 64), ["spf"]), actor, Now, ct);
        await ExternalScopes.CreateAsync(scope, new ExternalScopeRecord(s.Scope, 1, s.Asset, 1, s.Profile, 1,
            Now, Now.AddDays(1), "approved-test-scope", null), actor, Now, ct);
        await ExternalIntake.CreateRunAsync(scope, s.Run, s.Scope, 1, actor, Now, ct);
        await scope.CommitAsync(ct);
        return s;
    }

    private static byte[] Report(Setup s) => Encoding.UTF8.GetBytes(new JsonObject
    {
        ["schemaVersion"] = "sikkerheit-external-result-v1", ["organizationId"] = s.Org.ToString(),
        ["runId"] = s.Run.ToString(), ["assetId"] = s.Asset.ToString(), ["scopeRevision"] = 1, ["profileRevision"] = 1,
        ["adapter"] = "checkdmarc", ["toolVersion"] = "6.0.4", ["toolSha256"] = new string('a', 64),
        ["rulesRevision"] = "sha256:" + new string('b', 64), ["startedAt"] = "2026-10-29T08:00:00Z",
        ["completedAt"] = "2026-10-29T08:01:00Z", ["state"] = "completed",
        ["checks"] = new JsonArray(new JsonObject
        {
            ["checkId"] = "spf", ["status"] = "observed", ["reasonCode"] = null,
            ["facts"] = new JsonObject { ["recordPresent"] = true, ["valid"] = false, ["lookupCount"] = 11, ["allAction"] = "fail" },
        }),
    }.ToJsonString());

    [Fact]
    public async Task Operator_report_works_without_an_m365_connection_and_has_a_stable_receipt()
    {
        var s = await Seed();
        await using (var scope = await scopes.OrganizationAsync(s.Org, ct))
        {
            var receipt = await ExternalIntake.ImportOperatorReportAsync(scope, s.Run, Report(s), Now.AddMinutes(2), ct);
            Assert.Equal("operator_provided", receipt.SourceKind);
            Assert.False(receipt.Replayed);
            Assert.True(receipt.Coverage.Complete);
            Assert.Equal("example.test", (await ExternalAssets.FindAsync(scope, s.Asset, ct))!.Target.Host);
            await scope.CommitAsync(ct);
        }
        await using var replay = await scopes.OrganizationAsync(s.Org, ct);
        var duplicate = await ExternalIntake.ImportOperatorReportAsync(replay, s.Run, Report(s), Now.AddMinutes(3), ct);
        Assert.True(duplicate.Replayed);
        Assert.Equal("completed", (await ExternalIntake.FindAsync(replay, s.Run, ct))!.State);
    }

    [Fact]
    public async Task New_policy_facts_are_persisted_and_replayed_without_promoting_operator_provenance()
    {
        var s = await Seed();
        var report = JsonNode.Parse(Report(s))!.AsObject();
        var facts = report["checks"]![0]!["facts"]!;
        facts["valid"] = true; facts["lookupCount"] = 0;
        facts["authorization"] = new JsonObject
        { ["complete"] = false, ["ipv4PassPrefixMinimum"] = 0, ["ipv6PassPrefixMinimum"] = null };
        var bytes = Encoding.UTF8.GetBytes(report.ToJsonString());
        await using (var db = await scopes.OrganizationAsync(s.Org, ct))
        {
            var receipt = await ExternalIntake.ImportOperatorReportAsync(db, s.Run, bytes, Now.AddMinutes(2), ct);
            Assert.Equal("operator_provided", receipt.SourceKind);
            await db.CommitAsync(ct);
        }
        await using var saved = await scopes.OrganizationAsync(s.Org, ct);
        await using (var command = new NpgsqlCommand("select report::text from external_run where organization_id=@org and id=@id",
            saved.Connection, saved.Transaction))
        {
            command.Parameters.AddWithValue("org", s.Org); command.Parameters.AddWithValue("id", s.Run);
            var stored = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)!;
            Assert.False(stored["checks"]![0]!["facts"]!["authorization"]!["complete"]!.GetValue<bool>());
            Assert.Equal(0, stored["checks"]![0]!["facts"]!["authorization"]!["ipv4PassPrefixMinimum"]!.GetValue<int>());
        }
        var replay = await ExternalIntake.ImportOperatorReportAsync(saved, s.Run, bytes, Now.AddMinutes(3), ct);
        Assert.True(replay.Replayed); Assert.Equal("operator_provided", replay.SourceKind);
    }

    [Fact]
    public async Task Different_report_bytes_cannot_replace_a_committed_receipt()
    {
        var s = await Seed();
        await using (var scope = await scopes.OrganizationAsync(s.Org, ct))
        {
            await ExternalIntake.ImportOperatorReportAsync(scope, s.Run, Report(s), Now.AddMinutes(2), ct);
            await scope.CommitAsync(ct);
        }
        await using var attempt = await scopes.OrganizationAsync(s.Org, ct);
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() => ExternalIntake.ImportOperatorReportAsync(
            attempt, s.Run, Report(s).Concat(new byte[] { 32 }).ToArray(), Now.AddMinutes(3), ct));
        Assert.Equal("report_receipt_conflict", error.Code);
    }

    [Fact]
    public async Task Rls_hides_assets_profiles_scopes_and_runs_of_another_organization()
    {
        var a = await Seed(); var b = await Seed();
        await using var scope = await scopes.OrganizationAsync(a.Org, ct);
        Assert.Null(await ExternalAssets.FindAsync(scope, b.Asset, ct));
        Assert.Null(await ExternalProfiles.FindAsync(scope, b.Profile, 1, ct));
        Assert.Null(await ExternalScopes.FindAsync(scope, b.Scope, 1, ct));
        Assert.Null(await ExternalIntake.FindAsync(scope, b.Run, ct));
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            ExternalIntake.ImportOperatorReportAsync(scope, b.Run, Report(b), Now.AddMinutes(2), ct));
        Assert.Equal("run_not_found", error.Code);
    }

    [Fact]
    public async Task Revocation_and_asset_retirement_prevent_late_intake()
    {
        var s = await Seed();
        await using (var scope = await scopes.OrganizationAsync(s.Org, ct))
        {
            await ExternalScopes.RevokeAsync(scope, s.Scope, 1, Guid.NewGuid(), Now.AddSeconds(30), ct);
            await scope.CommitAsync(ct);
        }
        await using (var attempt = await scopes.OrganizationAsync(s.Org, ct))
        {
            var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
                ExternalIntake.ImportOperatorReportAsync(attempt, s.Run, Report(s), Now.AddMinutes(2), ct));
            Assert.Equal("scope_inactive", error.Code);
        }
        s = await Seed();
        await using (var scope = await scopes.OrganizationAsync(s.Org, ct))
        {
            await ExternalAssets.RetireAsync(scope, s.Asset, 1, Now.AddSeconds(30), ct);
            await scope.CommitAsync(ct);
        }
        await using var retired = await scopes.OrganizationAsync(s.Org, ct);
        Assert.Equal("scope_inactive", (await Assert.ThrowsAsync<ExternalValidationException>(() =>
            ExternalIntake.ImportOperatorReportAsync(retired, s.Run, Report(s), Now.AddMinutes(2), ct))).Code);
    }

    [Theory]
    [InlineData("host='changed.test'")]
    [InlineData("revision=revision+1")]
    [InlineData("status='retired'")]
    public async Task Canonical_asset_identity_cannot_be_rewritten_through_sql(string assignment)
    {
        var s = await Seed();
        await using var scope = await scopes.OrganizationAsync(s.Org, ct);
        await using var command = new NpgsqlCommand("update external_asset set " + assignment +
            " where organization_id=@org and id=@id", scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", s.Org); command.Parameters.AddWithValue("id", s.Asset);
        var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct));
        Assert.Equal(PostgresErrorCodes.CheckViolation, error.SqlState);
    }

    [Fact]
    public async Task Scope_definition_and_revocation_are_immutable_at_database_boundary()
    {
        var s = await Seed();
        await using var scope = await scopes.OrganizationAsync(s.Org, ct);
        await using var command = new NpgsqlCommand("""
            update external_scope set expires_at=expires_at+interval '1 hour'
            where organization_id=@org and id=@id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", s.Org); command.Parameters.AddWithValue("id", s.Scope);
        Assert.Equal(PostgresErrorCodes.CheckViolation,
            (await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct))).SqlState);
    }

    [Fact]
    public async Task Cross_organization_foreign_key_cannot_authorize_a_foreign_asset()
    {
        var a = await Seed(); var b = await Seed();
        await using var scope = await scopes.OrganizationAsync(a.Org, ct);
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            ExternalScopes.CreateAsync(scope, new ExternalScopeRecord(Guid.NewGuid(), 1, b.Asset, 1, a.Profile, 1,
                Now, Now.AddHours(1), "test-approval", null), Guid.NewGuid(), Now, ct));
        Assert.Equal("asset_revision_conflict", error.Code);
    }

    [Fact]
    public async Task Export_and_erasure_include_every_external_table_without_touching_another_client()
    {
        var a = await Seed(); var b = await Seed();
        await using (var scope = await scopes.OrganizationAsync(a.Org, ct))
        {
            var tables = new Dictionary<string, int>();
            await ExternalData.ExportAsync(scope, (table, bytes, count) =>
            {
                tables[table] = count;
                Assert.DoesNotContain(b.Org.ToString(), Encoding.UTF8.GetString(bytes));
                return Task.CompletedTask;
            }, ct);
            Assert.Equal(7, tables.Count);
            Assert.All(tables, row => Assert.Equal(row.Key is "external_execution" or "external_budget" or "external_schedule" ? 0 : 1, row.Value));
            await ExternalData.DeleteOrganizationDataAsync(scope, ct);
            Assert.Null(await ExternalAssets.FindAsync(scope, a.Asset, ct));
            Assert.Null(await ExternalIntake.FindAsync(scope, a.Run, ct));
            await scope.CommitAsync(ct);
        }
        await using var other = await scopes.OrganizationAsync(b.Org, ct);
        Assert.NotNull(await ExternalAssets.FindAsync(other, b.Asset, ct));
    }

    [Fact]
    public async Task Purge_is_scoped_and_retains_the_approval_and_asset_history()
    {
        var a = await Seed(); var b = await Seed();
        await using (var scope = await scopes.OrganizationAsync(a.Org, ct))
        {
            Assert.Equal(1, await ExternalData.PurgeRunsAsync(scope,
                new RetentionCuts(Now.AddDays(100), Now.AddDays(10), Now.AddDays(-265)), ct));
            Assert.Null(await ExternalIntake.FindAsync(scope, a.Run, ct));
            Assert.NotNull(await ExternalAssets.FindAsync(scope, a.Asset, ct));
            Assert.NotNull(await ExternalScopes.FindAsync(scope, a.Scope, 1, ct));
            await scope.CommitAsync(ct);
        }
        await using var other = await scopes.OrganizationAsync(b.Org, ct);
        Assert.NotNull(await ExternalIntake.FindAsync(other, b.Run, ct));
    }

    [Fact]
    public async Task Run_creation_replays_the_same_request_but_rejects_a_different_scope()
    {
        var s = await Seed();
        await using var scope = await scopes.OrganizationAsync(s.Org, ct);
        var replay = await ExternalIntake.CreateRunAsync(scope, s.Run, s.Scope, 1, Guid.NewGuid(), Now.AddMinutes(2), ct);
        Assert.Equal(Now, replay.CreatedAt);
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            ExternalIntake.CreateRunAsync(scope, s.Run, Guid.NewGuid(), 1, Guid.NewGuid(), Now.AddMinutes(2), ct));
        Assert.Equal("run_receipt_conflict", error.Code);
    }

    [Fact]
    public async Task A_terminal_receipt_cannot_be_rewritten_directly()
    {
        var s = await Seed();
        await using (var scope = await scopes.OrganizationAsync(s.Org, ct))
        {
            await ExternalIntake.ImportOperatorReportAsync(scope, s.Run, Report(s), Now.AddMinutes(2), ct);
            await scope.CommitAsync(ct);
        }
        await using var attempt = await scopes.OrganizationAsync(s.Org, ct);
        await using var command = new NpgsqlCommand("""
            update external_run set source_kind='managed_runner' where organization_id=@org and id=@id
            """, attempt.Connection, attempt.Transaction);
        command.Parameters.AddWithValue("org", s.Org); command.Parameters.AddWithValue("id", s.Run);
        Assert.Equal(PostgresErrorCodes.CheckViolation,
            (await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct))).SqlState);
    }
}
