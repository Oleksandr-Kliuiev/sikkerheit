using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>All native details, immutable snapshots and period boundaries using a mixed synthetic organization.</summary>
public sealed class NativeInformationReportTests(PostgresFixture postgres)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static JsonObject MacBatch(FakeAgent agent)
    {
        using var stream = typeof(NativeInformationReportTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var reader = new StreamReader(stream);
        var batch = agent.Batch(policyVersion: 2);
        batch["observations"] = JsonNode.Parse(reader.ReadToEnd())!["observations"]!.DeepClone();
        foreach (var o in batch["observations"]!.AsArray()) o!["observedAt"] = batch["completedAt"]!.DeepClone();
        return batch;
    }
    private async Task<AgentHost> HostAsync(string language)
    {
        var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PatchAsync($"/api/v1/organizations/{host.Org}", new { reportLanguage = language })).Status);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).ToArray();
            p["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) p["checks"]![id]!["assessmentMode"] = "informational";
        })).Status);
        return host;
    }
    private static async Task<(ReportSnapshot Snapshot, string Html, string Raw)> ReportAsync(AgentHost host)
    {
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        var prefix = $"/api/v1/organizations/{host.Org}/reports";
        var response = await host.Admin.PostAsync(prefix, new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html" });
        Assert.Equal(HttpStatusCode.Accepted, response.Status);
        await host.RunJobsAsync();
        var id = response.Body.GetProperty("id").GetGuid();
        var saved = await host.ReadAsync(s => s.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, AgentHost.Ct));
        var download = await host.Admin.DownloadAsync(prefix + "/" + id + "/download");
        Assert.Equal(HttpStatusCode.OK, download.Status);
        return (JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, Json)!, download.Text, saved.Snapshot!);
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public async Task Mixed_report_keeps_all_native_details_latest_at_period_end_in_one_language_and_is_immutable(string language)
    {
        await using var host = await HostAsync(language);
        var win = await host.EnrolledAsync("WINDOWS-LAB");
        var mac = host.NewAgent("MAC-LAB"); await mac.EnrollOkAsync(new() { Platform = "macos" }); await mac.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await win.SubmitAsync(SyntheticWindowsData.Batch(win, "healthy"))).Status);
        Assert.Equal(HttpStatusCode.OK, (await mac.SubmitAsync(MacBatch(mac))).Status);
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(2)); await win.StartSessionAsync(); await mac.StartSessionAsync();
        var latest = SyntheticWindowsData.Batch(win, "risky");
        FakeAgent.ObservationOf(latest,"WIN-001")["evidence"]!["freeBytes"] = 40L * 1073741824;
        FakeAgent.ObservationOf(latest,"WIN-015")["evidence"]!["products"]![0]!["name"] = "<script>synthetic</script>";
        Assert.Equal(HttpStatusCode.OK,(await win.SubmitAsync(latest)).Status);
        Assert.True((await win.SubmitAsync(latest)).Body.GetProperty("duplicate").GetBoolean());
        var macLatest = MacBatch(mac);
        var update = FakeAgent.ObservationOf(macLatest,"MAC-006")["evidence"]!;
        update["automaticCheckEnabled"] = null; update["automaticDownloadEnabled"] = false; update["criticalUpdateInstallEnabled"] = true;
        Assert.Equal(HttpStatusCode.OK,(await mac.SubmitAsync(macLatest)).Status);
        var expectedWinAt = DateTimeOffset.Parse(latest["completedAt"]!.GetValue<string>());
        var expectedMacAt = DateTimeOffset.Parse(macLatest["completedAt"]!.GetValue<string>());
        // New observations after this report's end must not replace the saved period's facts.
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T06:00:00Z")); await win.StartSessionAsync(); await mac.StartSessionAsync();
        var later = SyntheticWindowsData.Batch(win,"healthy");
        FakeAgent.ObservationOf(later,"WIN-001")["evidence"]!["freeBytes"] = 5L * 1073741824;
        Assert.Equal(HttpStatusCode.OK,(await win.SubmitAsync(later)).Status);
        Assert.Equal(HttpStatusCode.OK,(await mac.SubmitAsync(MacBatch(mac))).Status);
        var report = await ReportAsync(host); var rows = report.Snapshot.InformationalChecks!;
        var ids=AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).ToArray();
        Assert.Equal(ids.Length, rows.Count);Assert.Equal(ids.Length,rows.Select(r=>(r.CheckId,r.Subject.Type,r.Subject.Key)).Distinct().Count());
        foreach(var id in ids)
        {
            var row=Assert.Single(rows,r=>r.CheckId==id);
            Assert.Equal(id.StartsWith("MAC-", StringComparison.Ordinal) ? expectedMacAt : expectedWinAt, row.ObservedAt);
            Assert.NotEmpty(row.Explanation);Assert.NotEmpty(row.Facts!);
            Assert.Contains(ReportTexts.Get("information."+id,language),report.Html,StringComparison.Ordinal);
        }
        Assert.Equal("40.00 GiB",rows.Single(r=>r.CheckId=="WIN-001").Facts!.Single(f=>f.Label==ReportTexts.Get("fact.freeSpace",language)).Value);
        Assert.Contains("WINDOWS-LAB",rows.Single(r=>r.CheckId=="WIN-001").Subject.Name!,StringComparison.Ordinal);
        Assert.Equal(new[]{"unknownValue","no","yes"}.Select(k=>ReportTexts.Get(k,language)), rows.Single(r=>r.CheckId=="MAC-006").Facts!.Select(f=>f.Value));
        Assert.DoesNotContain("<script>",report.Html,StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;synthetic&lt;/script&gt;",report.Html,StringComparison.Ordinal);
        Assert.DoesNotContain("S-1-5-21-",report.Html,StringComparison.Ordinal); Assert.DoesNotContain(FakeAgent.Volume,report.Html,StringComparison.Ordinal);
        Assert.All(report.Snapshot.Coverage.Rows.Where(r=>ids.Contains(r.CheckId)),r=>Assert.Null(r.Result));
        var digest=SHA256.HashData(Encoding.UTF8.GetBytes(report.Html));
        await using(var scope=await host.Scopes.OrganizationAsync(host.Org,AgentHost.Ct))
        {
            await scope.Db.Assessments.ExecuteUpdateAsync(set=>set.SetProperty(a=>a.ObservationId,(Guid?)null)
                .SetProperty(a=>a.EvidenceAvailability,"expired"),AgentHost.Ct);
            await scope.CommitAsync(AgentHost.Ct);
        }
        var repeated=await ReportAsync(host);
        Assert.Equal(report.Raw,repeated.Raw);Assert.Equal(digest,SHA256.HashData(Encoding.UTF8.GetBytes(repeated.Html)));
        Assert.Empty(host.Factory.Graph.Requests);NativePlatformData.NoSecrets(host,win,report.Html);NativePlatformData.NoSecrets(host,mac,report.Html);
        var output=Environment.GetEnvironmentVariable("SIKKERHEIT_INFORMATIONAL_REPORT_ROOT");
        if(output is not null)
        {
            File.WriteAllText(Path.Combine(output,"mixed-"+language+".html"),report.Html);
            File.WriteAllText(Path.Combine(output,"mixed-"+language+".json"),report.Raw);
        }
    }

    [Fact]
    public async Task Missing_retained_evidence_and_unavailable_observation_remain_unknown_without_borrowing_other_facts()
    {
        await using var host=await HostAsync("en");var win=await host.EnrolledAsync();
        var batch=SyntheticWindowsData.Batch(win,"healthy");FakeAgent.MakeUnavailable(batch,"WIN-012","permission_denied");
        Assert.Equal(HttpStatusCode.OK,(await win.SubmitAsync(batch)).Status);
        await using(var scope=await host.Scopes.OrganizationAsync(host.Org,AgentHost.Ct))
        {
            await scope.Db.Assessments.Where(a=>a.CheckId=="WIN-001").ExecuteUpdateAsync(set=>set.SetProperty(a=>a.ObservationId,(Guid?)null)
                .SetProperty(a=>a.EvidenceAvailability,"expired"),AgentHost.Ct);
            await scope.CommitAsync(AgentHost.Ct);
        }
        var report=await ReportAsync(host);
        foreach(var id in new[]{"WIN-001","WIN-012"})
            Assert.Equal("Unknown",Assert.Single(report.Snapshot.InformationalChecks!.Single(r=>r.CheckId==id).Facts!).Value);
        Assert.Contains("denied",report.Snapshot.InformationalChecks!.Single(r=>r.CheckId=="WIN-012").Explanation,StringComparison.OrdinalIgnoreCase);
    }
}
