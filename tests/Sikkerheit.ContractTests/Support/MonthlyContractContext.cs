using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests.Support;

public abstract class MonthlyContractContext(PostgresFixture postgres) : IAsyncLifetime
{
    protected ContractHost Host { get; private set; } = null!;
    protected static CancellationToken Ct => ContractHost.Ct;
    protected static DateTimeOffset Start => DateTimeOffset.Parse("2026-09-30T22:00:00Z");
    protected static DateTimeOffset End => DateTimeOffset.Parse("2026-10-31T23:00:00Z");

    public async ValueTask InitializeAsync()
    {
        Host = await ContractHost.StartAsync(postgres);
        await Host.MoveToAsync(2026, 10, 1, 0);
    }

    public async ValueTask DisposeAsync() => await Host.DisposeAsync();

    protected async Task<(Guid Org, Report Report)> ReadyAsync()
    {
        var org = await Host.OrganizationAsync();
        await Host.MoveToAsync(2026, 11, 2, 8);
        var answer = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { kind = "monthly", periodStart = Start, periodEnd = End, format = "html" }, "Report");
        Assert.Equal(System.Net.HttpStatusCode.Accepted, answer.Status);
        var id = answer.Body.GetProperty("id").GetGuid();
        await Host.RunJobsAsync();
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        var report = await db.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, Ct);
        Assert.Equal("ready", report.State);
        return (org, report);
    }
}
