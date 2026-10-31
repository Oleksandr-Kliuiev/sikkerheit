using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("portal_api")]
public sealed class MonthlyPortalInvariantTests(PostgresFixture postgres) : MonthlyContractContext(postgres)
{
    [Fact]
    [Invariant("INV-260")]
    public async Task Current_month_wrong_midnight_wrong_kind_and_missing_kind_are_rejected()
    {
        var org = await Host.OrganizationAsync();
        var current = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { kind = "monthly", periodStart = Start, periodEnd = End, format = "html" });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, current.Status);
        await Host.MoveToAsync(2026, 11, 2, 8);
        var wrong = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { kind = "monthly", periodStart = Start.AddDays(1), periodEnd = End, format = "html" });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, wrong.Status);
        var missing = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { periodStart = Start, periodEnd = End, format = "html" });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, missing.Status);
        var wrongKind = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { kind = "annual", periodStart = Start, periodEnd = End, format = "html" });
        Assert.Equal("schema_violation", wrongKind.Code);
        var reader = await Host.SignInAsync("Reader");
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync($"/api/v1/organizations/{org}/reports",
            new { kind = "monthly", periodStart = Start, periodEnd = End, format = "html" })).Status);
    }

    [Fact]
    [Invariant("INV-262")]
    public async Task Repeated_ready_month_is_not_rebuilt_and_failed_month_can_be_requeued()
    {
        var (org, report) = await ReadyAsync();
        var body = new { kind = "monthly", periodStart = Start, periodEnd = End, format = "html" };
        var repeat = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", body, "Report");
        Assert.Equal(report.Id, repeat.Body.GetProperty("id").GetGuid());
        Assert.Equal("ready", repeat.Body.GetProperty("state").GetString());
        await Host.RunJobsAsync();
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        Assert.Equal(report.Snapshot, (await db.Db.Reports.SingleAsync(r => r.Id == report.Id, Ct)).Snapshot);
        var failed = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", new
        {
            kind = "monthly", periodStart = "2026-08-31T22:00:00Z", periodEnd = Start, format = "html",
        });
        var id = failed.Body.GetProperty("id").GetGuid();
        await db.Db.Reports.Where(r => r.Id == id).ExecuteUpdateAsync(u => u.SetProperty(r => r.State, "failed"), Ct);
        await db.CommitAsync(Ct);
        var retried = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", new
        {
            kind = "monthly", periodStart = "2026-08-31T22:00:00Z", periodEnd = Start, format = "html",
        });
        Assert.Equal(id, retried.Body.GetProperty("id").GetGuid());
        Assert.Equal("queued", retried.Body.GetProperty("state").GetString());
    }

    [Fact]
    [Invariant("INV-271")]
    public async Task Monday_month_is_excluded_from_the_weekly_portfolio()
    {
        var org = await Host.OrganizationAsync();
        await Host.MoveToAsync(2027, 3, 2, 8);
        var month = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", new
        {
            kind = "monthly", periodStart = "2027-01-31T23:00:00Z", periodEnd = "2027-02-28T23:00:00Z", format = "html",
        });
        var week = await Host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", new
        {
            kind = "weekly", periodStart = "2027-01-31T23:00:00Z", periodEnd = "2027-02-07T23:00:00Z", format = "html",
        });
        Assert.NotEqual(month.Body.GetProperty("id").GetGuid(), week.Body.GetProperty("id").GetGuid());
        var list = await Host.Admin.GetAsync("/api/v1/reports?week=2027-W05", "OrganizationWeekReportsPage");
        var reports = Assert.Single(list.Body.GetProperty("items").EnumerateArray()).GetProperty("reports");
        Assert.Equal("weekly", Assert.Single(reports.EnumerateArray()).GetProperty("kind").GetString());
    }

    [Fact]
    [Invariant("INV-273")]
    [Invariant("INV-275")]
    public async Task Html_print_and_csv_use_the_frozen_month_and_keep_security_headers()
    {
        var (org, report) = await ReadyAsync();
        var path = $"/api/v1/organizations/{org}/reports/{report.Id}";
        var html = await Host.Admin.DownloadAsync(path + "/download");
        Assert.Equal(HttpStatusCode.OK, html.Status);
        Assert.DoesNotContain("<script", html.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ReportEndpoints.ContentSecurityPolicy, html.Headers["Content-Security-Policy"]);
        var print = await Host.Admin.DownloadAsync(path + "/print");
        Assert.Equal(html.Body, print.Body);
        Assert.Equal(ReportEndpoints.PrintContentSecurityPolicy, print.Headers["Content-Security-Policy"]);
        var csv = await Host.Admin.DownloadAsync(path + "/download?format=csv");
        Assert.Equal(new byte[] { 0xef, 0xbb, 0xbf }, csv.Body[..3]);
        Assert.Single(csv.Text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries)); // Empty OpenAtEnd, no invented rows.
        Assert.Equal("2026-10", JsonDocument.Parse(report.Snapshot!).RootElement.GetProperty("periodKey").GetString());
    }
}
