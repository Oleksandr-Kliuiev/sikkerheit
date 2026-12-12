using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Real service/Graph stand-in/database flow: source fixes, recorded technician work, stale days and month output.</summary>
public sealed class MonthlyReportFlowTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Month_freezes_actual_collection_days_and_credits_only_recorded_work_before_a_verified_fix()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 1, 9);
        var tenant = factory.Graph.AddTenant();
        var alice = tenant.AddUser("alice");
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var created = await admin.PostAsync("/api/v1/organizations", new
        {
            name = "Monthly flow", timezone = "Europe/Oslo", reportLanguage = "en",
        }, "Organization");
        var org = created.Body.GetProperty("id").GetGuid();
        await admin.PostAsync($"/api/v1/organizations/{org}/m365-connection/consent", new { tenantHint = tenant.TenantId.ToString() });
        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync($"/api/v1/organizations/{org}/m365-connection/verify", new { })).Status);
        async Task Jobs()
        {
            var runner = factory.Services.GetRequiredService<JobRunner>();
            while (await runner.RunOnceAsync(Ct)) { }
        }
        await Jobs();
        var page = await admin.GetAsync($"/api/v1/organizations/{org}/findings?checkId=M365-001", "FindingPage");
        var finding = Assert.Single(page.Body.GetProperty("items").EnumerateArray());
        var findingId = finding.GetProperty("id").GetGuid();
        factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 2, 9);
        admin = await StaffClient.SignInAsync(factory, "Admin");
        var path = $"/api/v1/organizations/{org}/findings/{findingId}";
        var before = await admin.GetAsync(path, "Finding");
        var progressed = await admin.SendAsync(HttpMethod.Patch, path, """{"workflowState":"in_progress"}""", "Finding", before.ETag);
        Assert.Equal(HttpStatusCode.OK, progressed.Status);
        factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 12, 9);
        admin = await StaffClient.SignInAsync(factory, "Admin");
        tenant.Users[tenant.Users.IndexOf(alice)] = alice with { Methods = ["microsoftAuthenticator"] };
        await admin.PostAsync($"/api/v1/organizations/{org}/collection-runs", new { idempotencyKey = Guid.NewGuid() });
        await Jobs();
        factory.Clock.SetLocal("Europe/Oslo", 2026, 11, 2, 8);
        admin = await StaffClient.SignInAsync(factory, "Admin");
        var answer = await admin.PostAsync($"/api/v1/organizations/{org}/reports", new
        {
            kind = "monthly", periodStart = "2026-09-30T22:00:00Z", periodEnd = "2026-10-31T23:00:00Z", format = "html",
        }, "Report");
        var reportId = answer.Body.GetProperty("id").GetGuid();
        await Jobs();
        await using var db = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct);
        var row = await db.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, Ct);
        Assert.Equal("ready", row.State);
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
        Assert.Equal(19, snapshot.SnapshotVersion);
        Assert.NotNull(snapshot.Insights);
        Assert.Null(snapshot.Insights.Previous);
        var following = snapshot with { PeriodStart = snapshot.PeriodEnd, PeriodEnd = DateTimeOffset.Parse("2026-11-30T23:00:00Z") };
        var comparison = await ReportInsights.ReadAsync(db, following, Ct);
        var saved = JsonSerializer.Deserialize<ReportSummary>(row.Summary!, ApiJson.Options)!;
        Assert.Equal(new PreviousChanges(saved.Period!.NewFindings, saved.Period.ConfirmedFixes), comparison.Previous);
        var other = await ReportInsights.ReadAsync(db, following with { OrganizationId = Guid.NewGuid() }, Ct);
        Assert.Null(other.Previous);
        var changedZone = await ReportInsights.ReadAsync(db, following with { Timezone = "UTC" }, Ct);
        Assert.Null(changedZone.Previous);
        var monthly = snapshot.Monthly!;
        Assert.Equal("technician", Assert.Single(monthly.Fixes, f => f.Event.FindingId == findingId).Attribution);
        Assert.DoesNotContain(snapshot.OpenAtEnd, o => o.FindingId == findingId);
        Assert.Equal(31, monthly.Days.Count);
        Assert.All(monthly.Days, d => Assert.Empty(d.Coverage.Rows));
        Assert.Equal(2, monthly.Days.Count(d => d.Runs!.Any(r => r.State == "completed" && r.Count > 0)));
        Assert.Contains(monthly.Grid, g => g.Family == "user_mfa" && g.States[^1] == "unknown");
        Assert.Equal(12, monthly.Trend.Count);
        var html = await admin.DownloadAsync($"/api/v1/organizations/{org}/reports/{reportId}/download");
        Assert.Equal(HttpStatusCode.OK, html.Status);
        // No account names on the client pages; the short technical appendix after them may name the account.
        Assert.DoesNotContain("alice@", html.Text.Split("<section class=\"block appendix\"", StringSplitOptions.None)[0], StringComparison.OrdinalIgnoreCase);
    }
}
