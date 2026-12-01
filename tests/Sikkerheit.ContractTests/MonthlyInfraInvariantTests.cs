using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("infra")]
public sealed class MonthlyInfraInvariantTests(PostgresFixture postgres) : MonthlyContractContext(postgres)
{
    [Fact]
    [Invariant("INV-272")]
    public async Task Restore_marks_a_monthly_orphan_done_without_creating_a_weekly_job_for_it()
    {
        var org = await Host.OrganizationAsync();
        var key = ReportService.FileKey(org, "2026-09", Guid.NewGuid());
        Assert.True(ReportService.TryParseFileKey(key, out var id, out var period));
        Assert.Equal((org, "2026-09"), (id, period));
        Assert.False(ReportService.TryParseFileKey(key.Replace("2026-09", "2026-13", StringComparison.Ordinal), out _, out _));
        await Host.Factory.Services.GetRequiredService<IFileStore>().PutAsync(FileContainers.Reports, key,
            Encoding.UTF8.GetBytes("<html>monthly orphan</html>"), ReportService.ContentType, Ct);
        var replay = await Host.Factory.Services.GetRequiredService<RestoreReplay>().RunAsync(
            new(Host.Clock.GetUtcNow().AddMinutes(-1), Drill: true), Ct);
        // The quarantined month reached the client: its monthly_report is marked done so the scheduler does not make it again.
        Assert.Contains(replay.MonthlyReportsMarked, m => m.OrganizationId == org && m.Period == "2026-09" && m.Marked);
        Assert.DoesNotContain(replay.WeeklyReportsMarked, m => m.Period == "2026-09");
    }
}
