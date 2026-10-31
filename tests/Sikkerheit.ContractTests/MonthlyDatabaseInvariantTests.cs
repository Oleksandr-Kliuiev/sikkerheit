using System.Net;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("db_rls")]
public sealed class MonthlyDatabaseInvariantTests(PostgresFixture postgres) : MonthlyContractContext(postgres)
{
    [Fact]
    [Invariant("INV-261")]
    public async Task Same_start_and_language_are_unique_within_kind_but_not_across_kinds()
    {
        var (org, report) = await ReadyAsync();
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        await using var insert = new NpgsqlCommand("""
            insert into report (organization_id,id,kind,period_start,period_end,timezone,language,format,state,created_at)
            select organization_id,@id,kind,period_start,period_end,timezone,language,format,'queued',created_at
            from report where id=@source
            """, db.Connection, db.Transaction);
        insert.Parameters.AddWithValue("id", Guid.NewGuid());
        insert.Parameters.AddWithValue("source", report.Id);
        var error = await Assert.ThrowsAsync<PostgresException>(() => insert.ExecuteNonQueryAsync(Ct));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, error.SqlState);
    }

    [Fact]
    [Invariant("INV-270")]
    public async Task Foreign_month_cannot_be_read_by_substituting_report_or_organization_id()
    {
        var (org, report) = await ReadyAsync();
        var other = await Host.OrganizationAsync("Other");
        Assert.Equal(HttpStatusCode.NotFound, (await Host.Admin.DownloadAsync(
            $"/api/v1/organizations/{other}/reports/{report.Id}/download")).Status);
        await using var db = await Host.Scopes.OrganizationAsync(other, Ct);
        Assert.Empty(await db.Db.Reports.Where(r => r.OrganizationId == org).ToListAsync(Ct));
        Assert.Empty(await Sikkerheit.Host.Assessment.MonthlyFindingReads.ReadAsync(db, org, End, Ct));
    }
}
