using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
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
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).Concat(AgentPlatforms.Checks("linux")).ToArray();
            p["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) p["checks"]![id]!["assessmentMode"] = "informational";
        })).Status);
        return host;
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public async Task Linux_observations_flow_to_localized_immutable_report(string language)
    {
        await using var host = await HostAsync(language);
        var linux = host.NewAgent("LINUX-LAB");
        await linux.EnrollOkAsync(new() { Platform = "linux" });
        await linux.StartSessionAsync();
        using var stream = typeof(NativeInformationReportTests).Assembly.GetManifestResourceStream("LinuxReportExample.json")!;
        using var reader = new StreamReader(stream);
        var batch = linux.Batch(policyVersion: 2);
        batch["observations"] = JsonNode.Parse(reader.ReadToEnd())!["observations"]!.DeepClone();
        foreach (var item in batch["observations"]!.AsArray()) item!["observedAt"] = batch["completedAt"]!.DeepClone();
        Assert.Equal(HttpStatusCode.OK, (await linux.SubmitAsync(batch)).Status);

        var report = await ReportAsync(host);
        foreach (var id in AgentPlatforms.Checks("linux"))
        {
            var row = Assert.Single(report.Snapshot.InformationalChecks!, r => r.CheckId == id);
            Assert.NotEmpty(row.Facts!);
        }
        var disk = report.Snapshot.InformationalChecks!.Single(r => r.CheckId == "LIN-001");
        Assert.Contains(disk.Facts!, fact => fact.Value == "16.76 GiB");
        Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_source\"}", language), disk.Explanation);
        var firewall = report.Snapshot.InformationalChecks!.Single(r => r.CheckId == "LIN-003");
        Assert.Equal(ReportTexts.Get("yes", language), firewall.Facts![0].Value);
        Assert.Equal(ReportTexts.Get("unknownValue", language), firewall.Facts![1].Value);
        var ssh = report.Snapshot.InformationalChecks!.Single(r => r.CheckId == "LIN-004");
        Assert.Equal(ReportTexts.Get("no", language), ssh.Facts![1].Value);
        Assert.All(report.Snapshot.Coverage.Rows.Where(r => r.CheckId.StartsWith("LIN-", StringComparison.Ordinal)), r => Assert.Null(r.Result));
        var repeated = await ReportAsync(host);
        Assert.Equal(report.Raw, repeated.Raw);
        Assert.Equal(report.Html, repeated.Html);
        Assert.Empty(host.Factory.Graph.Requests);
        NativePlatformData.NoSecrets(host, linux, report.Html);
    }
    private static async Task<(ReportSnapshot Snapshot, string Html, string Raw)> ReportAsync(AgentHost host)
    {
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        var prefix = $"/api/v1/organizations/{host.Org}/reports";
        var response = await host.Admin.PostAsync(prefix, new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" });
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
        FakeAgent.ObservationOf(latest,"WIN-023")["evidence"]!["services"] = new JsonArray();
        var firewall = FakeAgent.ObservationOf(latest, "WIN-024")["evidence"]!;
        firewall["rulesInspected"] = 41; firewall["broadManagementAllowCount"] = 2; firewall["unresolvedRuleCount"] = 1;
        var credentials = FakeAgent.ObservationOf(latest, "WIN-025")["evidence"]!;
        credentials["lsaProtectionMode"] = "uefi_lock"; credentials["lsaProtectionRunning"] = null;
        credentials["wdigestUseLogonCredential"] = false;
        Assert.Equal(HttpStatusCode.OK,(await win.SubmitAsync(latest)).Status);
        Assert.True((await win.SubmitAsync(latest)).Body.GetProperty("duplicate").GetBoolean());
        var macLatest = MacBatch(mac);
        var xprotect = FakeAgent.ObservationOf(macLatest, "MAC-010")["evidence"]!;
        xprotect["configurationBundleVersion"] = "5368"; xprotect["payloadBundleVersion"] = "170";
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
        var nativeRows = rows.Where(r => ids.Contains(r.CheckId)).ToArray();
        Assert.Equal(ids.Length, nativeRows.Length);
        Assert.Equal(rows.Count, rows.Select(r => (r.CheckId, r.Subject.Type, r.Subject.Key)).Distinct().Count());
        Assert.Contains(rows, r => r.CheckId == "SYS-001" && r.Subject.Name == "WINDOWS-LAB");
        foreach(var id in ids)
        {
            var row=Assert.Single(rows,r=>r.CheckId==id);
            Assert.Equal(id.StartsWith("MAC-", StringComparison.Ordinal) ? expectedMacAt : expectedWinAt, row.ObservedAt);
            Assert.NotEmpty(row.Explanation);
            Assert.True(row.Facts is { Count: > 0 }, $"Missing saved information for {id} ({language})");
        }
        string HealthFact(string checkId, string key) => rows.Single(r => r.CheckId == checkId).Facts!
            .Single(f => f.Label == ReportTexts.Get("fact.health." + key, language)).Value;
        Assert.Equal(ReportTexts.Get("value.failed", language), HealthFact("WIN-026", "status"));
        Assert.Equal("52", HealthFact("WIN-027", "capacityPercent"));
        Assert.Equal("12", HealthFact("WIN-035", "crashes"));
        Assert.Equal("92", HealthFact("MAC-012", "capacityPercent"));
        Assert.Equal("0", HealthFact("MAC-015", "availableUpdates"));
        Assert.DoesNotContain(rows.Single(r => r.CheckId == "WIN-035").Facts!,
            fact => fact.Value.Contains("Synthetic.exe", StringComparison.Ordinal));
        Assert.Equal("40.00 GiB",rows.Single(r=>r.CheckId=="WIN-001").Facts!.Single(f=>f.Label==ReportTexts.Get("fact.freeSpace",language)).Value);
        var firewallFacts = rows.Single(r => r.CheckId == "WIN-024").Facts!;
        Assert.Equal("41", firewallFacts.Single(f => f.Label == ReportTexts.Get("fact.firewallRules", language)).Value);
        Assert.Equal("2", firewallFacts.Single(f => f.Label == ReportTexts.Get("fact.broadRules", language)).Value);
        Assert.Equal("1", firewallFacts.Single(f => f.Label == ReportTexts.Get("fact.unresolvedRules", language)).Value);
        var xprotectFacts = rows.Single(r => r.CheckId == "MAC-010").Facts!;
        Assert.Equal("5300", xprotectFacts.Single(f => f.Label == ReportTexts.Get("fact.xprotectVersion", language)).Value);
        Assert.Equal("5368", xprotectFacts.Single(f => f.Label == ReportTexts.Get("fact.xprotectBundleVersion", language)).Value);
        Assert.Equal("170", xprotectFacts.Single(f => f.Label == ReportTexts.Get("fact.payloadBundleVersion", language)).Value);
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct))
        {
            var saved = await scope.Db.Observations.SingleAsync(o => o.CheckId == "MAC-010" && o.ObservedAt == expectedMacAt, AgentHost.Ct);
            using var evidence = JsonDocument.Parse(saved.Evidence!);
            Assert.Equal("5368", evidence.RootElement.GetProperty("configurationBundleVersion").GetString());
            Assert.Equal("170", evidence.RootElement.GetProperty("payloadBundleVersion").GetString());
        }
        Assert.Equal(ReportTexts.Get("unknownValue", language), rows.Single(r => r.CheckId == "WIN-023").Facts!
            .Single(f => f.Label == ReportTexts.Get("fact.services", language)).Value);
        Assert.Contains("WINDOWS-LAB",rows.Single(r=>r.CheckId=="WIN-001").Subject.Name!,StringComparison.Ordinal);
        Assert.Equal(new[]{"unknownValue","no","yes"}.Select(k=>ReportTexts.Get(k,language)), rows.Single(r=>r.CheckId=="MAC-006").Facts!.Select(f=>f.Value));
        Assert.DoesNotContain("<script>",report.Html,StringComparison.OrdinalIgnoreCase);
        Assert.Contains(rows.Single(r => r.CheckId == "WIN-015").Facts!, f => f.Value.Contains("<script>synthetic</script>", StringComparison.Ordinal));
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
    public async Task Informational_system_checks_flow_from_assessment_to_immutable_html_snapshot()
    {
        await using var host = await HostAsync("en");
        var win = await host.EnrolledAsync("WINDOWS-LAB");
        Assert.Equal(HttpStatusCode.OK, (await win.SubmitAsync(SyntheticWindowsData.Batch(win, "healthy"))).Status);
        var report = await ReportAsync(host);
        var row = Assert.Single(report.Snapshot.InformationalChecks!, r => r.CheckId == "SYS-001");
        Assert.NotEmpty(row.Explanation);
        // From v9 SYS-001 is judged from the PCs at period end; its last stored answer can be older than the period.
        var html = WebUtility.HtmlDecode(report.Html);
        // From v14 the list of checks holds the assessed checks only (INV-352): a fact such as SYS-001 is not named anywhere.
        Assert.DoesNotContain(CheckNames.Name("SYS-001", report.Snapshot.Language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(row.Explanation, html, StringComparison.Ordinal);
        Assert.Contains(report.Snapshot.Coverage.Rows, r => r.CheckId == "SYS-001" && r.Category == "informational");
        var repeated = await ReportAsync(host);
        Assert.Equal(report.Raw, repeated.Raw);
        Assert.Equal(report.Html, repeated.Html);
    }

    [Fact]
    public async Task Missing_organization_assurance_sources_remain_unavailable_in_report()
    {
        await using var host = await HostAsync("en");
        var worker = new OrganizationAssuranceWorker(host.Scopes,
            new AssuranceOptions { Enabled = true, Customers = new() { [host.Org] = new() } },
            new ContractSchemas(), host.Clock, NullLogger<OrganizationAssuranceWorker>.Instance);
        await worker.RunOnceAsync(AgentHost.Ct);
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct))
        {
            var saved = await scope.Db.Observations.Where(o => o.Source == "server" && OrganizationAssurance.CheckIds.Contains(o.CheckId)).ToArrayAsync(AgentHost.Ct);
            // SYS-009 has its own source (the tenant's domains in public DNS): the assurance inputs never write it.
            Assert.Equal(OrganizationAssurance.CheckIds.Where(id => id != "SYS-009").Order(), saved.Select(o => o.CheckId).Order());
            Assert.All(saved, o => { Assert.Equal("unavailable", o.CollectionStatus); Assert.Equal("partial_data", o.ReasonCode); Assert.Null(o.Evidence); });
        }
        var report = await ReportAsync(host);
        foreach (var id in OrganizationAssurance.CheckIds.Where(id => id != "SYS-009"))
        {
            var row = Assert.Single(report.Snapshot.InformationalChecks!, r => r.CheckId == id);
            Assert.Contains("incomplete", row.Explanation, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(report.Snapshot.Coverage.Rows, r => r.CheckId == id && r.Result == null);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Incomplete_backup_snapshot_is_not_reported_as_a_success(bool assessed)
    {
        await using var host = await HostAsync("en");
        if (assessed)
            Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
            {
                foreach (var id in new[] { "SYS-005", "SYS-006" })
                {
                    p["checks"]![id]!["assessmentMode"] = "assessed";
                    p["checks"]![id]!["parameters"]!["expectedWorkloadIds"] = new JsonArray("backup-1");
                }
            })).Status);
        var path = Path.Combine(Path.GetTempPath(), "sikkerheit-assurance-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var now = host.Clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ");
            var snapshot = new { schemaVersion = "assurance-v1", organizationId = host.Org, revision = "synthetic",
                collectedAt = now, backup = new { provider = "synthetic", observedAt = now, complete = false,
                    workloads = new[] { new { id = "backup-1", lastSuccessAt = now, lastAttemptAt = now,
                        lastAttemptStatus = "success", retentionDays = 30, immutable = true,
                        lastRestoreTestAt = now, lastRestoreTestResult = "success" } } }, mail = (object?)null };
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(snapshot), AgentHost.Ct);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var worker = new OrganizationAssuranceWorker(host.Scopes,
                new AssuranceOptions { Enabled = true, Customers = new() { [host.Org] = new() { BackupSnapshotFile = path } } },
                new ContractSchemas(), host.Clock, NullLogger<OrganizationAssuranceWorker>.Instance);
            await worker.RunOnceAsync(AgentHost.Ct);
            await using (var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct))
            {
                foreach (var id in new[] { "SYS-005", "SYS-006" })
                {
                    var observation = await scope.Db.Observations.SingleAsync(o => o.CheckId == id, AgentHost.Ct);
                    Assert.Equal("collected", observation.CollectionStatus);
                    Assert.False(JsonNode.Parse(observation.Evidence!)!["complete"]!.GetValue<bool>());
                    var assessment = await scope.Db.Assessments.SingleAsync(a => a.CheckId == id, AgentHost.Ct);
                    Assert.Equal(assessed ? "unknown" : null, assessment.Result);
                    Assert.Equal("partial_data", assessment.ReasonCode);
                }
            }
            var report = await ReportAsync(host);
            foreach (var id in new[] { "SYS-005", "SYS-006" })
            {
                if (assessed)
                    Assert.Contains(report.Snapshot.Coverage.Rows, r => r.CheckId == id && r.Result == "unknown");
                else
                {
                    var row = Assert.Single(report.Snapshot.InformationalChecks!, r => r.CheckId == id);
                    Assert.Contains("incomplete", row.Explanation, StringComparison.OrdinalIgnoreCase);
                    Assert.Contains(report.Snapshot.Coverage.Rows, r => r.CheckId == id && r.Result == null);
                }
            }
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Incomplete_atera_inventory_keeps_coverage_unknown_even_with_an_unmapped_device()
    {
        await using var host = await HostAsync("en");
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
            p["checks"]!["SYS-004"]!["assessmentMode"] = "assessed")).Status);
        var path = Path.Combine(Path.GetTempPath(), "sikkerheit-inventory-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var inventory = new { schemaVersion = "atera-readonly-inventory-v1",
                capturedAt = host.Clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ"), complete = false,
                customers = new[] { new { customerId = "42" } }, agents = new[] { new { agentId = "123", customerId = "42" } } };
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(inventory), AgentHost.Ct);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var worker = new OrganizationAssuranceWorker(host.Scopes,
                new AssuranceOptions { Enabled = true, Customers = new() { [host.Org] = new() { AteraCustomerId = "42", AteraInventoryFile = path } } },
                new ContractSchemas(), host.Clock, NullLogger<OrganizationAssuranceWorker>.Instance);
            await worker.RunOnceAsync(AgentHost.Ct);
            await using (var scope = await host.Scopes.OrganizationAsync(host.Org, AgentHost.Ct))
            {
                var observation = await scope.Db.Observations.SingleAsync(o => o.CheckId == "SYS-004", AgentHost.Ct);
                Assert.Equal("collected", observation.CollectionStatus);
                var evidence = JsonNode.Parse(observation.Evidence!)!;
                Assert.False(evidence["atera"]!["complete"]!.GetValue<bool>());
                Assert.Equal("unmapped", evidence["devices"]![0]!["agent"]!.GetValue<string>());
                var assessment = await scope.Db.Assessments.SingleAsync(a => a.CheckId == "SYS-004", AgentHost.Ct);
                Assert.Equal("unknown", assessment.Result); Assert.Equal("partial_data", assessment.ReasonCode);
            }
            var report = await ReportAsync(host);
            Assert.Contains(report.Snapshot.Coverage.Rows, r => r.CheckId == "SYS-004" && r.Result == "unknown");
        }
        finally { File.Delete(path); }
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
