using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class MonthlyWorkerInvariantTests(PostgresFixture postgres) : MonthlyContractContext(postgres)
{
    [Fact]
    [Invariant("INV-263")]
    public async Task Ready_snapshot_is_immutable_and_missing_file_is_recovered_without_live_recalculation()
    {
        var (org, report) = await ReadyAsync();
        var path = $"/api/v1/organizations/{org}/reports/{report.Id}/download";
        var before = await Host.Admin.DownloadAsync(path);
        await Host.Factory.Services.GetRequiredService<IFileStore>().DeleteAsync(FileContainers.Reports, report.BlobKey!, Ct);
        var after = await Host.Admin.DownloadAsync(path);
        Assert.Equal(before.Body, after.Body);
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        await using var update = new NpgsqlCommand("update report set snapshot='{}'::jsonb where id=@id", db.Connection, db.Transaction);
        update.Parameters.AddWithValue("id", report.Id);
        Assert.Equal("P0001", (await Assert.ThrowsAsync<PostgresException>(() => update.ExecuteNonQueryAsync(Ct))).SqlState);
    }

    [Fact]
    [Invariant("INV-264")]
    public void Earlier_episode_and_future_signals_cannot_be_credited_to_the_technician()
    {
        Assert.Equal("unattributed", MonthlyReport.Attribution("WIN-002", Start, End, [Start.AddTicks(-1), End]));
        Assert.Equal("technician", MonthlyReport.Attribution("WIN-002", Start, End, [Start]));
        Assert.Equal("automatic", MonthlyReport.Attribution("WIN-007", Start, End, [Start]));
    }

    [Fact]
    [Invariant("INV-265")]
    public async Task Accepted_risk_and_policy_closing_do_not_count_as_verified_fixes()
    {
        var (_, row) = await ReadyAsync();
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
        var subject = new ReportSubject("device", "pc", "PC");
        var id = Guid.NewGuid();
        snapshot = snapshot with
        {
            Events = [new(id, "SYS-002", subject, "workflow_changed", "manual_action", "critical", Start),
                new(id, "SYS-002", subject, "resolved", "policy_change", "critical", Start)],
            Decisions = [new(id, "SYS-002", subject, "risk_accepted", "ESU", End.AddYears(1), null, Start, true)],
            OpenAtEnd = [new(id, "SYS-002", subject, "critical", "risk_accepted", Start, true)],
        };
        Assert.Equal(0, ReportSummary.From(snapshot).Verified);
        Assert.Empty(snapshot.Monthly!.Fixes);
        Assert.DoesNotContain("class=\"decision\"", ReportHtml.Render(snapshot).Split("</article>", StringSplitOptions.None)[0], StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-266")]
    public void Missing_applicable_pc_is_unknown_even_when_another_pc_passes()
    {
        var pass = new CoveragePair("device", "pc", "PC", "WIN-004", "required", "pass", null, null, Start, true, true, true);
        Assert.Equal("unknown", MonthlyReport.DayState([pass, pass with { SubjectKey = "missing", Fresh = false }]));
        Assert.Equal("ok", MonthlyReport.DayState([pass, pass with { SubjectKey = "mac", Category = "not_applicable", Fresh = false }]));
    }

    [Fact]
    [Invariant("INV-267")]
    [Invariant("INV-277")]
    public void Since_cannot_precede_available_assessment_history_and_its_boundary_is_marked()
    {
        var pass = new CoveragePair("device", "pc", "PC", "WIN-002", "required", "pass", null, null, Start, true, true, true);
        var coverage = new CoverageResult(Start, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, null, null, null, [pass]);
        var first = new DateOnly(2026, 10, 1);
        var row = Assert.Single(MonthlyReport.Grid([new(first, coverage), new(first.AddDays(1), coverage)], first));
        Assert.Equal(first, row.Since);
        Assert.True(row.SinceTruncated);
        var changed = Assert.Single(MonthlyReport.Grid([
            new(first, coverage with { Rows = [pass with { Fresh = false }] }), new(first.AddDays(1), coverage)], first));
        Assert.Equal(first.AddDays(1), changed.Since);
        Assert.False(changed.SinceTruncated);
    }

    [Fact]
    [Invariant("INV-268")]
    public async Task Missing_owner_and_due_date_are_not_invented_on_client_pages()
    {
        var (_, row) = await ReadyAsync();
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
        var id = Guid.NewGuid();
        snapshot = snapshot with
        {
            OpenAtEnd = [new(id, "WIN-002", new("device", "pc", "PC"), "critical", "in_progress", Start, true)],
            Monthly = snapshot.Monthly! with { Work = [new(id, null, null)] },
        };
        var pages = ReportHtml.Render(snapshot).Split("<main class=\"report\">", StringSplitOptions.None)[1]
            .Split("</main>", StringSplitOptions.None)[0];
        Assert.DoesNotContain("Frist:", pages, StringComparison.Ordinal);
        Assert.DoesNotContain("Ansvarlig:", pages, StringComparison.Ordinal);
        Assert.DoesNotContain("ikke satt", pages, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-269")]
    public void Trend_does_not_extend_into_the_next_month_and_keeps_local_iso_weeks()
    {
        var windows = MonthlyReport.TrendWindows(TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo"), End);
        Assert.Equal(12, windows.Count);
        Assert.Equal(End, windows[^1].End);
        Assert.True(windows[^1].Partial);
        Assert.Equal("2026-W44", windows[^1].Key);
        Assert.All(windows, w => Assert.True(w.End <= End));
    }

    [Fact]
    [Invariant("INV-274")]
    public async Task Missing_monthly_language_cannot_fall_back_to_nb()
    {
        var (_, row) = await ReadyAsync();
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)! with { Language = "fr" };
        Assert.Contains("monthly", ReportHtml.MissingTranslations(snapshot));
        Assert.Throws<MonthlyReportTranslationException>(() => ReportHtml.Render(snapshot));
    }

    [Fact]
    [Invariant("INV-276")]
    public async Task Old_month_does_not_promise_raw_details_after_ninety_days()
    {
        var org = await Host.OrganizationAsync();
        // The month's beginning is past 90 days even though its end is still within the raw retention window.
        await Host.MoveToAsync(2027, 1, 15, 8);
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        var organization = await db.Db.Organizations.SingleAsync(Ct);
        var snapshot = await ReportBuilder.BuildAsync(db, organization, new()
        {
            Id = Guid.NewGuid(), OrganizationId = org, Kind = "monthly", Timezone = organization.Timezone,
            Language = "nb", PeriodStart = Start, PeriodEnd = End,
        }, Host.Clock.GetUtcNow(), Ct);
        Assert.True(snapshot.DetailsExpired);
    }
}
