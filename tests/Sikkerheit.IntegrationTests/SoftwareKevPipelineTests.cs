using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Synthetic reviewed applicability, API/DB/finding/report flow. Does not query CISA or any client.</summary>
public sealed class SoftwareKevPipelineTests(PostgresFixture postgres)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static JsonNode Catalog() => JsonNode.Parse("""
        {"revision":"synthetic-reviewed-kev","publishedAt":"2026-10-30T07:00:00Z","products":[
          {"name":"Synthetic Browser","publisher":"Synthetic Vendor","architecture":"x64","latestVersion":"2.0",
           "cpe":null,"advisoriesComplete":true,"advisories":[{"id":"CVE-2026-12345","exactVersion":null,
             "startIncluding":"1.0","startExcluding":null,"endIncluding":null,"endExcluding":"2.0"}]}],
         "kev":{"sourceUrl":"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
           "catalogVersion":"2026.10.29","dateReleased":"2026-10-29T18:00:00Z","retrievedAt":"2026-10-30T07:00:00Z",
           "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entries":[
             {"id":"CVE-2026-12345","dateAdded":"2026-10-29","ransomwareCampaignUse":"known","forensicTriage":"yes"}]}}
        """)!;

    [Theory]
    [InlineData("en", "weekly")]
    [InlineData("nb", "weekly")]
    [InlineData("nn", "weekly")]
    [InlineData("en", "monthly")]
    public async Task Reviewed_kev_flows_through_policy_signed_intake_one_finding_and_immutable_report(string language, string kind)
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 30, 8, 0, 0, TimeSpan.Zero));
        var prefix = $"/api/v1/organizations/{host.Org}";
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PatchAsync(prefix, new { reportLanguage = language })).Status);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011", "WIN-015", "WIN-016");
            p["checks"]!["WIN-016"]!["assessmentMode"] = "assessed";
            p["checks"]!["WIN-016"]!["parameters"]!["catalog"] = Catalog();
        })).Status);
        var agent = await host.EnrolledAsync("SYNTHETIC-WINDOWS-KEV");
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        batch["observations"] = new JsonArray(batch["observations"]!.AsArray().Where(row =>
            row!["checkId"]!.GetValue<string>() is "WIN-011" or "WIN-015" or "WIN-016").Select(row => row!.DeepClone()).ToArray());
        FakeAgent.ObservationOf(batch, "WIN-015")["evidence"] = JsonNode.Parse("""
            {"products":[{"name":"Synthetic Browser","publisher":"Synthetic Vendor","version":"1.5",
             "architecture":"x64","scope":"machine"}],"complete":true,"scope":"machine_and_loaded_users"}
            """);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        Assert.True((await agent.SubmitAsync(batch)).Body.GetProperty("duplicate").GetBoolean());
        var assessment = Assert.Single(await host.AssessmentsAsync("WIN-016", "current"));
        Assert.Equal("fail", assessment.Result); Assert.Equal("critical", assessment.Severity);
        Assert.Contains("software.kev_fail", assessment.BasisSnapshot, StringComparison.Ordinal);
        Assert.Single(await host.FindingsAsync("WIN-016"));
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");
        var week = ReportPeriod.WeekOf(zone, host.Clock.GetUtcNow());
        var period = kind == "weekly" ? ReportPeriod.Week(zone, week.Year, week.Week)
            : ReportPeriod.Month(zone, 2026, 10);
        await host.MoveToAsync(period.End.AddHours(1));
        var response = await host.Admin.PostAsync(prefix + "/reports", new { periodStart = FakeAgent.Time(period.Start),
            periodEnd = FakeAgent.Time(period.End), format = "html", kind });
        Assert.Equal(HttpStatusCode.Accepted, response.Status); await host.RunJobsAsync();
        var id = response.Body.GetProperty("id").GetGuid();
        var saved = await host.ReadAsync(s => s.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, AgentHost.Ct));
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, Json)!;
        var detail = Assert.Single(snapshot.SoftwareRisks!);
        Assert.Equal(assessment.Id, detail.AssessmentId); Assert.Equal("fresh", detail.KevStatus);
        Assert.Equal(2, detail.SourcePolicyVersion); Assert.Equal(2, detail.EvaluatedPolicyVersion);
        Assert.Equal(assessment.RuleVersion, detail.RuleVersion);
        Assert.Equal("2026.10.29", detail.KevRevision); Assert.Equal(new string('a', 64), detail.KevSourceSha256);
        Assert.Contains("CISA KEV", detail.Explanation, StringComparison.Ordinal);
        Assert.Single(snapshot.OpenAtEnd, row => row.CheckId == "WIN-016");
        var download = await host.Admin.DownloadAsync(prefix + "/reports/" + id + "/download");
        Assert.Equal(HttpStatusCode.OK, download.Status);
        // The issue is in the report in plain words; the list of programs and CVEs stays in the snapshot and on the customer page.
        Assert.Contains(Sikkerheit.Host.Assessment.CheckNames.Name("WIN-016", language), WebUtility.HtmlDecode(download.Text), StringComparison.Ordinal);
        Assert.Contains("CVE-2026-12345", saved.Snapshot!, StringComparison.Ordinal);
        Assert.DoesNotContain("CVE-2026-12345", download.Text.Split("<section class=\"block appendix\"")[0], StringComparison.Ordinal);
        var originalHtml = ReportHtml.Render(snapshot);
        Assert.Equal(download.Text, originalHtml);
        // A new review after period end must not decorate the older report with a newer source.
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["checks"]!["WIN-016"]!["parameters"]!["catalog"]!["kev"] = null)).Status);
        await host.RunJobsAsync();
        Assert.Single(await host.FindingsAsync("WIN-016"));
        var repeated = await host.Admin.DownloadAsync(prefix + "/reports/" + id + "/download");
        Assert.Equal(originalHtml, repeated.Text);
        Assert.Equal(originalHtml, ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, Json)!));
        Assert.Empty(host.Factory.Graph.Requests); NativePlatformData.NoSecrets(host, agent, repeated.Text);
        var output = Environment.GetEnvironmentVariable("SIKKERHEIT_SOFTWARE_REPORT_ROOT");
        if (output is not null)
        {
            await File.WriteAllTextAsync(Path.Combine(output, $"kev-{kind}-{language}.html"), download.Text, AgentHost.Ct);
            await File.WriteAllTextAsync(Path.Combine(output, $"kev-{kind}-{language}.json"), saved.Snapshot, AgentHost.Ct);
        }
    }
}
