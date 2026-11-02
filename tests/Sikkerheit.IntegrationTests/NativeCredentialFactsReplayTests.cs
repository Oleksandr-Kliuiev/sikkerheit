using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Opt-in saved native evidence replay. Signing identity and transport are synthetic, not the installed agent.</summary>
public sealed class NativeCredentialFactsReplayTests(PostgresFixture postgres)
{
    public static bool Enabled => Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_CREDENTIAL_PROBE") is not null;
    public static bool LegacyEnabled => Environment.GetEnvironmentVariable("SIKKERHEIT_LEGACY_CREDENTIAL_REPORTS") is not null;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [Fact(SkipUnless = nameof(LegacyEnabled), Skip = "Explicit saved v5 native report byte comparison only")]
    public async Task Six_saved_v5_reports_keep_identical_html_after_responsive_layout_is_added()
    {
        var root = Environment.GetEnvironmentVariable("SIKKERHEIT_LEGACY_CREDENTIAL_REPORTS")!;
        foreach (var language in new[] { "en", "nb", "nn" })
        foreach (var mode in new[] { "informational", "assessed" })
        {
            var name = Path.Combine(root, $"native-credential-{language}-{mode}");
            var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(await File.ReadAllTextAsync(name + ".json", AgentHost.Ct), Json)!;
            Assert.Equal(5, snapshot.SnapshotVersion);
            Assert.Equal(await File.ReadAllTextAsync(name + ".html", AgentHost.Ct), ReportHtml.Render(snapshot));
        }
    }

    [Theory(SkipUnless = nameof(Enabled), Skip = "Explicit private native credential evidence replay only")]
    [InlineData("en", false, "weekly")][InlineData("nb", false, "weekly")][InlineData("nn", false, "weekly")]
    [InlineData("en", true, "weekly")][InlineData("nb", true, "weekly")][InlineData("nn", true, "weekly")]
    [InlineData("en", false, "monthly")][InlineData("nb", false, "monthly")][InlineData("nn", false, "monthly")]
    [InlineData("en", true, "monthly")][InlineData("nb", true, "monthly")][InlineData("nn", true, "monthly")]
    public async Task Exact_native_fact_survives_signed_intake_retry_assessment_and_immutable_report(string language, bool assessed, string kind)
    {
        var path = Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_CREDENTIAL_PROBE")!;
        var digest = Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_CREDENTIAL_PROBE_SHA256");
        Assert.Matches("^[a-f0-9]{64}$", digest!);
        var bytes = await File.ReadAllBytesAsync(path, AgentHost.Ct);
        Assert.Equal(digest, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        var native = JsonNode.Parse(File.ReadAllText(path))!;
        Assert.Equal("sikkerheit-windows-native-reference-v2", native["schemaVersion"]!.GetValue<string>());
        Assert.Equal("x64", native["processArchitecture"]!.GetValue<string>());
        Assert.True(native["localSystem"]!.GetValue<bool>());
        Assert.False(native["identityBound"]!.GetValue<bool>());
        Assert.False(native["installedServiceChanged"]!.GetValue<bool>());
        Assert.Equal(Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_CREDENTIAL_COLLECTOR_SHA256"),
            native["collectorAssemblySha256"]!.GetValue<string>());
        var observation = Assert.Single(native["checks"]!.AsArray(), item => item!["checkId"]!.GetValue<string>() == "WIN-025")!;
        Assert.Equal("collected", observation["collectionStatus"]!.GetValue<string>());
        var observed = observation["observedAt"]!.GetValue<DateTimeOffset>();
        var storedTime = new DateTimeOffset(observed.UtcTicks - observed.UtcTicks % TimeSpan.TicksPerMicrosecond, TimeSpan.Zero);
        // This qualification needs an actual negative PPL result; no synthetic replacement is permitted.
        Assert.False(observation["evidence"]!["lsaProtectionRunning"]!.GetValue<bool>());

        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        await host.MoveToAsync(observed.AddMinutes(-10));
        var prefix = $"/api/v1/organizations/{host.Org}";
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PatchAsync(prefix, new { reportLanguage = language })).Status);
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            p["activeCheckIds"] = new JsonArray("WIN-011", "WIN-025");
            p["checks"]!["WIN-025"]!["assessmentMode"] = assessed ? "assessed" : "informational";
            p["checks"]!["WIN-025"]!["freshnessWindowHours"] = 168;
        })).Status);
        var agent = await host.EnrolledAsync("NATIVE-FACT-REPLAY");
        await host.MoveToAsync(observed.AddMinutes(1));
        await agent.StartSessionAsync();
        var batch = agent.Batch(observed.AddSeconds(10), policyVersion: 2);
        var heartbeat = FakeAgent.ObservationOf(batch, "WIN-011").DeepClone();
        var row = observation.DeepClone().AsObject();
        row["collectorVersion"] = "0.3.3"; row["subject"] = new JsonObject { ["type"] = "device" };
        // Probe metadata has 100ns ticks; the wire contract and PostgreSQL use UTC microseconds.
        row["observedAt"] = storedTime.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", System.Globalization.CultureInfo.InvariantCulture);
        row.Remove("reasonCode"); batch["observations"] = new JsonArray(heartbeat, row);
        var reply = await agent.SubmitAsync(batch);
        NativePlatformData.NoSecrets(host, agent, reply.Text);
        Assert.True(reply.Status == HttpStatusCode.OK, reply.Text);
        Assert.True((await agent.SubmitAsync(batch)).Body.GetProperty("duplicate").GetBoolean());
        var savedFact = await host.ReadAsync(s => s.Db.Observations.AsNoTracking().SingleAsync(o => o.CheckId == "WIN-025", AgentHost.Ct));
        Assert.True(JsonNode.DeepEquals(observation["evidence"], JsonNode.Parse(savedFact.Evidence!)));
        // PostgreSQL timestamptz stores microseconds, while the probe may contain 100ns ticks.
        Assert.Equal(storedTime, savedFact.ObservedAt);
        var assessment = Assert.Single(await host.AssessmentsAsync("WIN-025", "current"));
        if (assessed)
        {
            Assert.Equal("fail", assessment.Result); Assert.Equal("critical", assessment.Severity);
            Assert.Single(await host.FindingsAsync("WIN-025"));
        }
        else
        {
            Assert.Null(assessment.Result); Assert.Equal("informational", assessment.AssessmentMode);
            Assert.Empty(await host.FindingsAsync("WIN-025"));
        }
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");
        var week = ReportPeriod.WeekOf(zone, observed); var local = TimeZoneInfo.ConvertTime(observed, zone);
        var period = kind == "weekly" ? ReportPeriod.Week(zone, week.Year, week.Week) : ReportPeriod.Month(zone, local.Year, local.Month);
        await host.MoveToAsync(period.End.AddHours(1));
        var request = await host.Admin.PostAsync(prefix + "/reports", new { periodStart = FakeAgent.Time(period.Start),
            periodEnd = FakeAgent.Time(period.End), format = "html", kind });
        Assert.Equal(HttpStatusCode.Accepted, request.Status); await host.RunJobsAsync();
        var id = request.Body.GetProperty("id").GetGuid();
        var saved = await host.ReadAsync(s => s.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, AgentHost.Ct));
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, Json)!;
        Assert.Equal(7, snapshot.SnapshotVersion);
        if (assessed) Assert.Contains(snapshot.OpenAtEnd, r => r.CheckId == "WIN-025");
        else
        {
            var detail = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == "WIN-025");
            Assert.Equal(storedTime, detail.ObservedAt); Assert.Equal(4, detail.Facts!.Count);
        }
        var download = await host.Admin.DownloadAsync(prefix + "/reports/" + id + "/download");
        Assert.Equal(HttpStatusCode.OK, download.Status); Assert.Contains("WIN-025", download.Text, StringComparison.Ordinal);
        Assert.Equal(ReportHtml.Render(snapshot), download.Text);
        NativePlatformData.NoSecrets(host, agent, download.Text); Assert.Empty(host.Factory.Graph.Requests);
        var output = Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_CREDENTIAL_OUTPUT");
        if (output is not null)
        {
            var stem = $"native-credential-{language}-{(assessed ? "assessed" : "informational")}-{kind}";
            await File.WriteAllTextAsync(Path.Combine(output, stem + ".html"), download.Text, AgentHost.Ct);
            await File.WriteAllTextAsync(Path.Combine(output, stem + ".json"), saved.Snapshot, AgentHost.Ct);
        }
    }
}
