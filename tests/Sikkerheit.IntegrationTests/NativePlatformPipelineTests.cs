using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Native evidence replay through actual ASP.NET API, RLS database, history and report endpoints.</summary>
public sealed class NativePlatformPipelineTests(PostgresFixture postgres)
{
    public static bool Enabled => NativePlatformData.Enabled;
    [Theory(SkipUnless = nameof(Enabled), Skip = "Explicit private native platform laboratory only")]
    [InlineData("windows")]
    [InlineData("macos")]
    public async Task Native_facts_keep_history_retry_and_late_projection_consistent(string platform)
    {
        await using var host = await NativePlatformData.HostAsync(postgres, platform);
        var agent = host.NewAgent("NATIVE-REPLAY-" + platform);
        await agent.EnrollOkAsync(new() { Platform = platform });
        await agent.StartSessionAsync();
        var initial = NativePlatformData.Batch(agent, platform, "native", 1);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(initial)).Status);
        var first = await NativePlatformData.HashesAsync(host);
        var retry = await agent.SubmitAsync(initial);
        Assert.Equal(HttpStatusCode.OK, retry.Status);
        Assert.True(retry.Body.GetProperty("duplicate").GetBoolean());
        Assert.Equal(first.Count, (await NativePlatformData.HashesAsync(host)).Count);
        Assert.True(NativePlatformData.Completed(platform, "latest") > NativePlatformData.Completed(platform, "native"));
        var latest = NativePlatformData.Batch(agent, platform, "latest", 2);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(latest)).Status);
        var current = await host.DeviceAsync(agent.DeviceId!.Value);
        Assert.Equal(2, current.ProjectionSequence);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(NativePlatformData.Batch(agent, platform, "native", 3))).Status);
        var device = await host.DeviceAsync(agent.DeviceId.Value);
        Assert.Equal(2, device.ProjectionSequence);
        Assert.Equal(3, device.LastAcceptedSequence);
        var hashes = await NativePlatformData.HashesAsync(host);
        var ids = NativePlatformData.CheckIds(platform);
        Assert.Equal(ids.Length * 3, hashes.Count);
        Assert.All(first, row => Assert.Equal(row.Value, hashes[row.Key]));
        foreach (var id in ids)
        {
            var assessments = await host.AssessmentsAsync(id, "current");
            Assert.Equal(2, assessments.Count);
            Assert.All(assessments, assessment =>
            {
                Assert.Equal("informational", assessment.AssessmentMode);
                Assert.Null(assessment.Result);
            });
        }
        var prefix = $"/api/v1/organizations/{host.Org}";
        var all = new List<JsonElement>(); string? cursor = null;
        do
        {
            var page = await host.Admin.GetAsync(prefix + "/assessments?scope=all&limit=25" +
                (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
            Assert.Equal(HttpStatusCode.OK, page.Status);
            all.AddRange(page.Body.GetProperty("items").EnumerateArray().Select(x => x.Clone()));
            cursor = page.Body.GetProperty("nextCursor").GetString();
        } while (cursor is not null);
        var nativeRows = all.Where(x => ids.Contains(x.GetProperty("checkId").GetString())).ToArray();
        Assert.Equal(ids.Length * 3, nativeRows.Length);
        Assert.Equal(all.Count, all.Select(x => x.GetProperty("id").GetGuid()).Distinct().Count());
        Assert.Contains(nativeRows, x => x.GetProperty("assessmentScope").GetString() == "historical");
        var other = platform == "windows" ? "MAC-" : "WIN-";
        Assert.DoesNotContain(all, x => x.GetProperty("checkId").GetString()!.StartsWith(other, StringComparison.Ordinal));
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");
        var week = ReportPeriod.WeekOf(zone, NativePlatformData.Completed(platform, "latest"));
        var period = ReportPeriod.Week(zone, week.Year, week.Week);
        await host.MoveToAsync(period.End.AddHours(1));
        var report = await host.Admin.PostAsync(prefix + "/reports", new
        { periodStart = FakeAgent.Time(period.Start), periodEnd = FakeAgent.Time(period.End), format = "html", kind = "weekly" });
        Assert.Equal(HttpStatusCode.Accepted, report.Status);
        await host.RunJobsAsync();
        var file = await host.Admin.DownloadAsync(prefix + "/reports/" + report.Body.GetProperty("id").GetString() + "/download");
        Assert.Equal(HttpStatusCode.OK, file.Status);
        var reportId = report.Body.GetProperty("id").GetGuid();
        var saved = await host.ReadAsync(scope => scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, AgentHost.Ct));
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        foreach (var id in ids)
        {
            Assert.Contains(snapshot.Coverage.Rows, row => row.CheckId == id && row.Category == "informational" && row.Result is null);
            var detail = Assert.Single(snapshot.InformationalChecks!, row => row.CheckId == id);
            Assert.NotEmpty(detail.Explanation);
            Assert.NotEmpty(detail.Facts!);
            Assert.Equal(NativePlatformData.Load(platform, "latest")["observations"]!.AsArray()
                .Single(o => o!["checkId"]!.GetValue<string>() == id)!["observedAt"]!.GetValue<DateTimeOffset>(), detail.ObservedAt);
            Assert.Contains(id, file.Text, StringComparison.Ordinal);
        }
        // Server freshness is informational in addition to the native collector details.
        var serverDetail = Assert.Single(snapshot.InformationalChecks!, row => row.CheckId == "SYS-001");
        Assert.Equal("NATIVE-REPLAY-" + platform, serverDetail.Subject.Name);
        Assert.Equal(ids.Length + 1, snapshot.InformationalChecks!.Count);
        Assert.Contains("SYS-001", file.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(snapshot.Coverage.Rows, row => row.CheckId.StartsWith(other, StringComparison.Ordinal));
        Assert.NotEmpty(file.Text);
        Assert.DoesNotContain("<script", file.Text, StringComparison.OrdinalIgnoreCase);
        NativePlatformData.NoSecrets(host, agent, file.Text);
        Assert.Empty(host.Factory.Graph.Requests);
        File.WriteAllText(Path.Combine(NativePlatformData.Root, platform + "-report.html"), file.Text);
        File.WriteAllText(Path.Combine(NativePlatformData.Root, platform + "-report-snapshot.json"), saved.Snapshot);
        NativePlatformData.Receipt(platform + "-pipeline", new
        { passed = true, checks = ids.Length, slices = 3, observations = hashes.Count, retryDuplicate = true,
            projectionSequence = 2, lateHistory = true, informational = true, htmlDownloaded = true,
            secretMatches = 0, cloudRequests = 0, nativeFactsReplay = true, nativeTransport = false,
            reportCoverageChecks = ids.Length, nativeInformationalDetailSupported = true });
    }
}
