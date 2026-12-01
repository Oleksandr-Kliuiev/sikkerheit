using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>
/// What is not in a client's policy is not in its reports. A client with problems outside the core moves to Kjerne: those problems
/// close, and the reports of the following periods say nothing about the checks that left.
/// </summary>
public sealed class InactiveCheckReportTests(PostgresFixture postgres)
{
    private const string Oslo = "Europe/Oslo";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Plain(string html) => Regex.Replace(WebUtility.HtmlDecode(html), "<[^>]+>", " ");

    private static async Task<(ReportSnapshot Snapshot, string Html)> ReportAsync(AgentHost host, string kind, string start, string end)
    {
        var answer = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/reports", new { kind, periodStart = start, periodEnd = end, format = "html" }, "Report");
        Assert.Equal(HttpStatusCode.Accepted, answer.Status);
        var id = answer.Body.GetProperty("id").GetGuid();
        await host.RunJobsAsync();
        await using var scope = await host.Scopes.OrganizationAsync(host.Org, Ct);
        var row = await scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, Ct);
        Assert.Equal("ready", row.State);
        var download = await host.Admin.DownloadAsync($"/api/v1/organizations/{host.Org}/reports/{id}/download");
        return (JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!, download.Text);
    }

    private static void AssertAbsent(IReadOnlyList<string> inactive, ReportSnapshot snapshot, string html)
    {
        Assert.Empty(snapshot.CheckIds.Intersect(inactive));
        Assert.Empty(snapshot.Coverage.Rows.Select(r => r.CheckId).Intersect(inactive));
        var text = Plain(html);
        Assert.All(inactive, id =>
        {
            Assert.DoesNotContain(id, text, StringComparison.Ordinal);
            Assert.DoesNotContain(CheckNames.Name(id, snapshot.Language), text, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task A_check_outside_the_policy_appears_nowhere_in_the_reports_after_it_left()
    {
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p =>
        {
            p["checks"]!["SYS-009"]!["assessmentMode"] = "assessed";
            p["checks"]!["SYS-009"]!["parameters"]!["expectedDomains"] = new JsonArray("kunde.no");
            p["checks"]!["SYS-010"]!["assessmentMode"] = "assessed";
            p["checks"]!["SYS-010"]!["parameters"]!["rules"] = new JsonArray(new JsonObject { ["name"] = "pokerstars", ["publisher"] = null, ["severity"] = "critical" });
        })).Status);

        // Problems outside the core: low disk (agent), unwanted software (server, per PC) and mail authentication (server, whole client).
        var agent = await host.EnrolledAsync("PC-KJERNE");
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        FakeAgent.ObservationOf(batch, "WIN-001")["evidence"]!["freeBytes"] = 1_000_000;
        FakeAgent.ObservationOf(batch, "WIN-015")["evidence"] = JsonNode.Parse("""
            {"products":[{"name":"PokerStars","publisher":"PokerStars Ltd","version":"7.1","architecture":"x86","scope":"loaded_user"}],
             "complete":true,"scope":"machine_and_loaded_users"}
            """);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, Ct))
        {
            var facts = new Dictionary<string, JsonObject?>
            {
                ["SYS-009"] = JsonNode.Parse($$"""
                    {"tenantId":"{{Guid.NewGuid()}}","observedAt":"{{FakeAgent.Time(host.Clock.GetUtcNow().AddMinutes(-1))}}","complete":true,"smtpAuthDisabled":true,
                     "mailboxes":[],"domains":[{"name":"kunde.no","spf":"fail","dkim":"pass","dmarc":"pass"}]}
                    """)!.AsObject(),
            };
            await OrganizationAssurance.WriteAsync(scope, (await Policies.CurrentAsync(scope, Ct))!, facts, new ContractSchemas(), host.Clock.GetUtcNow(), "source_change", Ct);
            await scope.CommitAsync(Ct);
        }
        await host.RunJobsAsync();
        foreach (var id in new[] { "WIN-001", "SYS-010", "SYS-009" })
            Assert.Equal("open", Assert.Single(await host.FindingsAsync(id)).TechnicalState);

        // The client moves over.
        var library = await host.Admin.GetAsync("/api/v1/policy-templates", "PolicyTemplatePage");
        var kjerne = library.Body.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("content").GetProperty("scope").GetString() == "core");
        var id_ = kjerne.GetProperty("id").GetGuid();
        var preview = await host.Admin.PostAsync($"/api/v1/policy-templates/{id_}/preview", new { organizationIds = new[] { host.Org } }, "PolicyTemplatePreview", "\"1\"");
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        var item = preview.Body.GetProperty("items")[0];
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/policy-template-applications",
            new { templateId = id_, templateRevision = 1, previewToken = item.GetProperty("previewToken").GetString() },
            "PolicyTemplateApplication", "\"" + item.GetProperty("policyVersion").GetInt32() + "\"")).Status);
        await host.RunJobsAsync();
        foreach (var id in new[] { "WIN-001", "SYS-010", "SYS-009" })
            Assert.NotEqual("open", Assert.Single(await host.FindingsAsync(id)).TechnicalState);

        var (configuration, _) = await host.PolicyAsync();
        using var document = JsonDocument.Parse(configuration.ToJsonString());
        var inactive = Catalog.Checks.Select(c => c.CheckId).Where(id => !PolicyImpact.Active(document.RootElement, id)).ToArray();
        Assert.Contains("WIN-001", inactive);
        Assert.Contains("SYS-009", inactive);
        Assert.Contains("SYS-010", inactive);

        // The first whole week after the change, and the first whole month.
        host.Clock.SetLocal(Oslo, 2026, 10, 26, 7);
        await host.MoveToAsync(host.Clock.GetUtcNow());
        var (week, weekHtml) = await ReportAsync(host, "weekly", "2026-10-18T22:00:00Z", "2026-10-25T23:00:00Z");
        Assert.Equal(ReportSnapshot.CurrentVersion, week.SnapshotVersion);
        AssertAbsent(inactive, week, weekHtml);

        host.Clock.SetLocal(Oslo, 2026, 12, 1, 8);
        await host.MoveToAsync(host.Clock.GetUtcNow());
        var (month, monthHtml) = await ReportAsync(host, "monthly", "2026-10-31T23:00:00Z", "2026-11-30T23:00:00Z");
        AssertAbsent(inactive, month, monthHtml);
    }
}
