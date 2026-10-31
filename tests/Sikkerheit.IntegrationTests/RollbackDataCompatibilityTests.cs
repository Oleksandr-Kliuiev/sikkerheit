using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class RollbackDataCompatibilityTests(PostgresFixture postgres)
{
    [Fact]
    public async Task New_data_and_ready_report_survive_fallback_reader()
    {
        var fallback = Environment.GetEnvironmentVariable("SIKKERHEIT_FALLBACK_RUNNER");
        if (fallback is null) return; // This opt-in lab requires two separately built assemblies.
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
        });
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            var ids = AgentPlatforms.Checks("windows").Concat(AgentPlatforms.Checks("macos")).ToArray();
            p["activeCheckIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            foreach (var id in ids) p["checks"]![id]!["assessmentMode"] = "informational";
        })).Status);
        var agent = host.NewAgent("MAC-ROLLBACK-LAB");
        await agent.EnrollOkAsync(new() { Platform = "macos" }); await agent.StartSessionAsync();
        using var stream = typeof(RollbackDataCompatibilityTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var reader = new StreamReader(stream);
        var batch = agent.Batch(policyVersion: 2);
        batch["observations"] = JsonNode.Parse(await reader.ReadToEndAsync(AgentHost.Ct))!["observations"]!.DeepClone();
        foreach (var item in batch["observations"]!.AsArray()) item!["observedAt"] = batch["completedAt"]!.DeepClone();
        FakeAgent.ObservationOf(batch, "MAC-010")["evidence"]!["configurationBundleVersion"] = "5368";
        FakeAgent.ObservationOf(batch, "MAC-010")["evidence"]!["payloadBundleVersion"] = "170";
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var other = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other synthetic AS", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        Assert.Equal(HttpStatusCode.Created, other.Status);
        var otherOrg = other.Body.GetProperty("id").GetGuid();
        var queued = batch.DeepClone().AsObject();
        queued["scanId"] = Guid.NewGuid().ToString(); queued["sequence"] = batch["sequence"]!.GetValue<long>() + 1;
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        var prefix = $"/api/v1/organizations/{host.Org}/reports";
        var created = await host.Admin.PostAsync(prefix, new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" });
        Assert.Equal(HttpStatusCode.Accepted, created.Status); await host.RunJobsAsync();
        var reportId = created.Body.GetProperty("id").GetGuid();
        var download = await host.Admin.DownloadAsync(prefix + "/" + reportId + "/download");
        Assert.Equal(HttpStatusCode.OK, download.Status);

        var process = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        process.ArgumentList.Add(fallback); process.ArgumentList.Add("-method");
        process.ArgumentList.Add("Sikkerheit.IntegrationTests.RollbackDataCompatibilityTests.Fallback_reader_child");
        process.ArgumentList.Add("-noColor");
        process.Environment.Remove("SIKKERHEIT_FALLBACK_RUNNER");
        process.Environment["SIKKERHEIT_ROLLBACK_DB"] = host.Factory.ConnectionString;
        process.Environment["SIKKERHEIT_ROLLBACK_ORG"] = host.Org.ToString();
        process.Environment["SIKKERHEIT_ROLLBACK_OTHER_ORG"] = otherOrg.ToString();
        process.Environment["SIKKERHEIT_ROLLBACK_REPORT"] = reportId.ToString();
        process.Environment["SIKKERHEIT_ROLLBACK_FILES"] = host.Factory.FilesDirectory;
        process.Environment["SIKKERHEIT_ROLLBACK_SHA"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(download.Text)));
        using var child = Process.Start(process)!;
        var syntheticAgent = new JsonObject { ["privateKey"] = Convert.ToBase64String(agent.Key.ExportPkcs8PrivateKey()),
            ["deviceId"] = agent.DeviceId!.Value.ToString(), ["installationId"] = agent.InstallationId.ToString(),
            ["batch"] = batch.DeepClone(), ["queued"] = queued };
        await child.StandardInput.WriteLineAsync(syntheticAgent.ToJsonString());
        child.StandardInput.Close();
        var output = child.StandardOutput.ReadToEndAsync(AgentHost.Ct);
        var errors = child.StandardError.ReadToEndAsync(AgentHost.Ct);
        await child.WaitForExitAsync(AgentHost.Ct);
        var stdout = await output;
        Assert.True(child.ExitCode == 0, stdout + (await errors));
        Assert.Contains("fallback-data-and-report-verified", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fallback_reader_child()
    {
        var db = Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_DB");
        if (db is null) return;
        var org = Guid.Parse(Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_ORG")!);
        var otherOrg = Guid.Parse(Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_OTHER_ORG")!);
        var report = Guid.Parse(Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_REPORT")!);
        await using var factory = new ApiFactory(db, filesDirectory: Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_FILES"));
        factory.Clock.Set(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        factory.Settings["Jobs:Enabled"] = "false"; factory.Settings["Jobs:SchedulerEnabled"] = "false";
        var input = JsonNode.Parse((await Console.In.ReadLineAsync(AgentHost.Ct))!)!;
        using (var agent = new FakeAgent(factory, "unused", Guid.Parse(input["installationId"]!.GetValue<string>())))
        {
            agent.DeviceId = Guid.Parse(input["deviceId"]!.GetValue<string>());
            agent.Key.Dispose(); agent.Key = ECDsa.Create();
            agent.Key.ImportPkcs8PrivateKey(Convert.FromBase64String(input["privateKey"]!.GetValue<string>()), out _);
            await agent.StartSessionAsync();
            var replay = await agent.SubmitAsync(input["batch"]!.AsObject());
            Assert.Equal(HttpStatusCode.OK, replay.Status);
            Assert.True(replay.Body.GetProperty("duplicate").GetBoolean());
            var delivered = await agent.SubmitAsync(input["queued"]!.AsObject());
            Assert.Equal(HttpStatusCode.OK, delivered.Status);
            Assert.False(delivered.Body.GetProperty("duplicate").GetBoolean());
        }
        factory.Clock.Set(DateTimeOffset.Parse("2026-11-02T07:00:00Z"));
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        await using (var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, AgentHost.Ct))
        {
            var savedRows = await scope.Db.Observations.Where(o => o.CheckId == "MAC-010").ToArrayAsync(AgentHost.Ct);
            Assert.Equal(2, savedRows.Length);
            var saved = savedRows[0];
            var evidence = JsonNode.Parse(saved.Evidence!)!;
            Assert.Equal("5368", evidence["configurationBundleVersion"]!.GetValue<string>());
            Assert.Equal("170", evidence["payloadBundleVersion"]!.GetValue<string>());
        }
        var download = await admin.DownloadAsync($"/api/v1/organizations/{org}/reports/{report}/download");
        Assert.Equal(HttpStatusCode.OK, download.Status);
        Assert.Equal(Environment.GetEnvironmentVariable("SIKKERHEIT_ROLLBACK_SHA"), Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(download.Text))));
        await using (var otherScope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(otherOrg, AgentHost.Ct))
        {
            Assert.Empty(await otherScope.Db.Observations.Where(o => o.OrganizationId == org && o.CheckId == "MAC-010").ToArrayAsync(AgentHost.Ct));
            Assert.Empty(await otherScope.Db.Reports.Where(r => r.Id == report).ToArrayAsync(AgentHost.Ct));
        }
        var foreignDownload = await admin.DownloadAsync($"/api/v1/organizations/{otherOrg}/reports/{report}/download");
        Assert.Equal(HttpStatusCode.NotFound, foreignDownload.Status);
        var prefix = $"/api/v1/organizations/{org}/reports";
        var created = await admin.PostAsync(prefix, new { periodStart = "2026-09-30T22:00:00Z",
            periodEnd = "2026-10-31T23:00:00Z", format = "html", kind = "monthly" });
        Assert.Equal(HttpStatusCode.Accepted, created.Status);
        var runner = factory.Services.GetRequiredService<JobRunner>();
        while (await runner.RunOnceAsync(AgentHost.Ct)) { }
        var monthly = await admin.DownloadAsync(prefix + "/" + created.Body.GetProperty("id").GetGuid() + "/download");
        Assert.Equal(HttpStatusCode.OK, monthly.Status);
        Assert.Contains("MAC-ROLLBACK-LAB", monthly.Text, StringComparison.Ordinal);
        Console.WriteLine("fallback-data-and-report-verified");
    }
}
