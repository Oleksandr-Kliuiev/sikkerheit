using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>
/// The clients of the test VPS, through the real service: one with PCs only (two Windows, two Macs, one Mac goes silent) and one
/// with Microsoft 365 only. The weekly and the monthly report follow the integrations each client has (snapshot v7).
/// </summary>
public sealed class IntegratedReportFlowTests(PostgresFixture postgres)
{
    private const string Oslo = "Europe/Oslo";
    private const string GlobalAdministrator = "62e90394-69f5-4237-9190-012177145e10";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static void Sample(string name, string html)
    {
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_REPORT_SAMPLES_ROOT") is not { } root) return;
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, name + ".html"), html);
    }

    private static string Plain(string html) => Regex.Replace(WebUtility.HtmlDecode(html), "<[^>]+>", "");

    private static string Between(string html, string from, string to) =>
        html.Split(from, StringSplitOptions.None)[1].Split(to, StringSplitOptions.None)[0];

    private static JsonObject MacBatch(FakeAgent agent)
    {
        using var stream = typeof(IntegratedReportFlowTests).Assembly.GetManifestResourceStream("MacReportExample.json")!;
        using var reader = new StreamReader(stream);
        var batch = agent.Batch();
        batch["observations"] = JsonNode.Parse(reader.ReadToEnd())!["observations"]!.DeepClone();
        foreach (var o in batch["observations"]!.AsArray()) o!["observedAt"] = batch["completedAt"]!.DeepClone();
        return batch;
    }

    private static async Task<(ReportSnapshot Snapshot, string Html)> ReportAsync(StaffClient admin, Func<Task> jobs,
        DbScopes scopes, Guid org, string kind, string start, string end)
    {
        var answer = await admin.PostAsync($"/api/v1/organizations/{org}/reports", new { kind, periodStart = start, periodEnd = end, format = "html" },
            "Report");
        Assert.Equal(HttpStatusCode.Accepted, answer.Status);
        var id = answer.Body.GetProperty("id").GetGuid();
        await jobs();
        await using (var scope = await scopes.OrganizationAsync(org, Ct))
        {
            var row = await scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, Ct);
            Assert.Equal("ready", row.State);
            var download = await admin.DownloadAsync($"/api/v1/organizations/{org}/reports/{id}/download");
            Assert.Equal(HttpStatusCode.OK, download.Status);
            var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
            // The stored file is exactly what the stored snapshot renders.
            Assert.Equal(download.Text, ReportHtml.Render(snapshot));
            return (snapshot, download.Text);
        }
    }

    [Fact]
    public async Task Pc_only_client_reports_count_its_pcs_name_the_silent_mac_and_leave_out_microsoft_365()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PatchAsync($"/api/v1/organizations/{host.Org}", new { name = "Kontor AS" })).Status);
        async Task At(int month, int day, int hour)
        {
            host.Clock.SetLocal(Oslo, 2026, month, day, hour);
            await host.MoveToAsync(host.Clock.GetUtcNow());
        }
        async Task<FakeAgent> Enrolled(string name, string platform, int n)
        {
            var agent = host.NewAgent(name, smbiosUuid: $"4C4C4544-0042-3510-8058-B4C04F4E37{n:00}",
                machineGuid: $"8C1F7A2E-3B4D-4E5F-9A6B-7C8D9E0F1A{n:00}");
            await agent.EnrollOkAsync(new() { Platform = platform });
            await agent.StartSessionAsync();
            return agent;
        }
        async Task Scan(FakeAgent agent)
        {
            Assert.Equal(HttpStatusCode.OK, (await agent.CheckInAsync()).Status);
            Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Platform == "macos" ? MacBatch(agent) : agent.Batch())).Status);
        }

        // 14 October: two Windows PCs and two Macs register and send a full scan. KONTOR-MAC2 is not heard from again.
        var pcs = new[] { await Enrolled("KONTOR-PC1", "windows", 1), await Enrolled("KONTOR-PC2", "windows", 2),
            await Enrolled("KONTOR-MAC1", "macos", 3) };
        var silentMac = await Enrolled("KONTOR-MAC2", "macos", 4);
        foreach (var agent in pcs.Append(silentMac)) await Scan(agent);
        await host.RunJobsAsync();
        foreach (var day in new[] { 19, 22, 25 })
        {
            await At(10, day, 10);
            foreach (var agent in pcs) { await agent.StartSessionAsync(); await Scan(agent); }
            await host.RunJobsAsync();
        }

        await At(10, 26, 7);
        var (week, weekHtml) = await ReportAsync(host.Admin, host.RunJobsAsync, host.Scopes, host.Org, "weekly",
            "2026-10-18T22:00:00Z", "2026-10-25T23:00:00Z");
        Sample("weekly-pc-only-nb", weekHtml);
        Assert.Equal(ReportSnapshot.CurrentVersion, week.SnapshotVersion);
        var devices = week.Monitoring!.Devices.ToDictionary(d => d.Name);
        Assert.Equal(4, devices.Count);
        Assert.Equal(["fresh", "fresh", "fresh", "stale"], new[] { "KONTOR-PC1", "KONTOR-PC2", "KONTOR-MAC1", "KONTOR-MAC2" }
            .Select(n => devices[n].State));
        Assert.True(devices["KONTOR-MAC2"].LastDataAt < DateTimeOffset.Parse("2026-10-15T00:00:00Z"));
        Assert.Equal(72, week.Monitoring.DeviceFreshnessHours);
        Assert.DoesNotContain("<h2>Microsoft 365</h2>", weekHtml, StringComparison.Ordinal);
        Assert.Contains("<h2>Windows</h2>", weekHtml, StringComparison.Ordinal);
        Assert.Contains("<h2>macOS</h2>", weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("runs", "nb"), weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("runsM365", "nb"), weekHtml, StringComparison.Ordinal);
        var sources = Plain(Between(weekHtml, "<section class=\"sources\"", "</section>"));
        Assert.Contains("4 (Windows 2, macOS 2)", sources, StringComparison.Ordinal);
        Assert.Contains("3 av 4", sources, StringComparison.Ordinal);
        Assert.Contains("KONTOR-MAC2 (macOS): siste data 14.10.2026", sources, StringComparison.Ordinal);
        Assert.Contains("Ikke en del av overvåkingen: Microsoft 365.", sources, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"(?:M365|WIN|MAC|SYS|LIN)-\d{3}", Plain(weekHtml.Split("<div class=\"technical-details\">")[0]));

        // The rest keep reporting to the end of the month.
        foreach (var day in new[] { 28, 31 })
        {
            await At(10, day, 10);
            foreach (var agent in pcs) { await agent.StartSessionAsync(); await Scan(agent); }
            await host.RunJobsAsync();
        }
        await At(11, 2, 8);
        var (month, monthHtml) = await ReportAsync(host.Admin, host.RunJobsAsync, host.Scopes, host.Org, "monthly",
            "2026-09-30T22:00:00Z", "2026-10-31T23:00:00Z");
        Sample("monthly-pc-only-nb", monthHtml);
        // Seventeen days without contact: dormant, and a question for the client on page 1.
        Assert.Equal("dormant", month.Monitoring!.Devices.Single(d => d.Name == "KONTOR-MAC2").State);
        Assert.Equal(3, month.Monitoring.Devices.Count(d => d.Fresh));
        var sheets = monthHtml.Split("<main class=\"report\">")[1].Split("</main>")[0];
        var first = Plain(sheets.Split("<article class=\"sheet\"")[1]);
        Assert.Contains("KONTOR-MAC2 har ikke sendt data siden 14 okt. 2026", first, StringComparison.Ordinal);
        Assert.DoesNotContain("Vi trenger ingen svar fra dere denne måneden.", first, StringComparison.Ordinal);
        Assert.Contains("PC-er med ferske data3 / 4", first, StringComparison.Ordinal);
        var third = sheets.Split("<article class=\"sheet\"")[3];
        Assert.DoesNotContain("<h3>Microsoft 365</h3>", third, StringComparison.Ordinal);
        Assert.Contains("<span>Microsoft 365</span>", third, StringComparison.Ordinal);
        Assert.Contains("Windows 2 · macOS 2", Plain(third), StringComparison.Ordinal);
        var appendix = monthHtml.Split("<div class=\"technical-appendix\">")[1];
        Assert.DoesNotContain("class=\"executive\"", appendix, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(appendix, "<dt>Periode</dt>"));
        Assert.Contains("PC-er ved periodens slutt", appendix, StringComparison.Ordinal);
        Assert.Empty(host.Factory.Graph.Requests);
    }

    [Fact]
    public async Task Microsoft_365_only_client_reports_leave_out_the_pc_sections()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        factory.Clock.SetLocal(Oslo, 2026, 10, 14, 9);
        var tenant = factory.Graph.AddTenant();
        tenant.SecurityDefaults = true;
        tenant.GrantPolicies.Clear();
        tenant.AddUser("alice");
        tenant.AddUser("bob", methods: "microsoftAuthenticator");
        tenant.AddUser("carol", methods: "microsoftAuthenticator");
        tenant.Assignments.Add((tenant.AddUser("admin0", methods: "fido2").Id, GlobalAdministrator, false));
        tenant.Assignments.Add((tenant.AddUser("admin1", methods: "fido2").Id, GlobalAdministrator, false));
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var created = await admin.PostAsync("/api/v1/organizations", new { name = "Fjord AS", timezone = Oslo, reportLanguage = "nb" },
            "Organization");
        var org = Guid.Parse(created.Body.GetProperty("id").GetString()!);
        await admin.PostAsync($"/api/v1/organizations/{org}/m365-connection/consent", new { tenantHint = tenant.TenantId.ToString() });
        Assert.Equal("active", (await admin.PostAsync($"/api/v1/organizations/{org}/m365-connection/verify", new { }, "TenantConnection"))
            .Body.GetProperty("status").GetString());
        var scopes = factory.Services.GetRequiredService<DbScopes>();
        async Task Jobs()
        {
            var runner = factory.Services.GetRequiredService<JobRunner>();
            while (await runner.RunOnceAsync(Ct)) { }
        }
        await Jobs();
        async Task CollectAt(int month, int day, int hour)
        {
            factory.Clock.SetLocal(Oslo, 2026, month, day, hour);
            admin = await StaffClient.SignInAsync(factory, "Admin");
            Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync($"/api/v1/organizations/{org}/collection-runs",
                new { idempotencyKey = Guid.NewGuid() }, "CollectionRun")).Status);
            await Jobs();
        }
        foreach (var day in new[] { 20, 23, 25 }) await CollectAt(10, day, 20);

        factory.Clock.SetLocal(Oslo, 2026, 10, 26, 7);
        admin = await StaffClient.SignInAsync(factory, "Admin");
        var (week, weekHtml) = await ReportAsync(admin, Jobs, scopes, org, "weekly", "2026-10-18T22:00:00Z", "2026-10-25T23:00:00Z");
        Sample("weekly-m365-only-nb", weekHtml);
        Assert.Empty(week.Monitoring!.Devices);
        Assert.Contains("<h2>Microsoft 365</h2>", weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("<h2>Windows</h2>", weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("<h2>macOS</h2>", weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("windowsNone", "nb"), weekHtml, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("devices.title", "nb"), weekHtml, StringComparison.Ordinal);
        var sources = Plain(Between(weekHtml, "<section class=\"sources\"", "</section>"));
        Assert.Contains("Microsoft 365Ferske data", sources, StringComparison.Ordinal);
        Assert.Contains("Brukerkontoer kontrollert5", sources, StringComparison.Ordinal);
        Assert.Contains("Med administratorrolle2", sources, StringComparison.Ordinal);
        Assert.Contains("Ikke en del av overvåkingen: PC-er (Windows og Mac).", sources, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("runsM365", "nb"), weekHtml, StringComparison.Ordinal);

        await CollectAt(10, 30, 20);
        factory.Clock.SetLocal(Oslo, 2026, 11, 2, 8);
        admin = await StaffClient.SignInAsync(factory, "Admin");
        var (_, monthHtml) = await ReportAsync(admin, Jobs, scopes, org, "monthly", "2026-09-30T22:00:00Z", "2026-10-31T23:00:00Z");
        Sample("monthly-m365-only-nb", monthHtml);
        var sheets = monthHtml.Split("<main class=\"report\">")[1].Split("</main>")[0];
        Assert.Contains("<div class=\"kpis kpis-3\">", sheets, StringComparison.Ordinal);
        Assert.DoesNotContain("PC-er med ferske data", sheets, StringComparison.Ordinal);
        var third = sheets.Split("<article class=\"sheet\"")[3];
        Assert.Contains("dager med innsamling i oktober", third, StringComparison.Ordinal);
        Assert.Contains("<span>PC-er (Windows og Mac)</span>", third, StringComparison.Ordinal);
        Assert.DoesNotContain("<h3>PC-er</h3>", third, StringComparison.Ordinal);
        Assert.DoesNotContain("alice@", Plain(sheets), StringComparison.OrdinalIgnoreCase);
    }
}
