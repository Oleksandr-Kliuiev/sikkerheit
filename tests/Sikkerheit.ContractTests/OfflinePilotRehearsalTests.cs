using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>One continuous technician journey through the real API, database, queue, rules, report and export.
/// Graph, Entra, Teams and Blob are local stand-ins; this never closes SP-01/SP-02 or pilot acceptance.</summary>
public sealed class OfflinePilotRehearsalTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Onboard_collect_assign_remediate_report_export_with_role_and_client_boundaries()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        await host.MoveToAsync(2026, 10, 7, 10);
        var org = await host.OrganizationAsync("Local pilot AS", "en");
        var other = await host.OrganizationAsync("Separate customer AS");
        var tenant = host.Tenant();
        var user = tenant.AddUser("kari");
        await host.ConnectAsync(org, tenant);
        await host.RunJobsAsync();
        await host.CollectAsync(org);
        var finding = Assert.Single((await host.FindingsAsync(org, "M365-001")));
        Assert.Equal("open", finding.TechnicalState);
        var technician = await host.SignInAsync("Technician");
        var reader = await host.SignInAsync("Reader");
        var path = $"/api/v1/organizations/{org}/findings/{finding.Id}";
        var version = await host.ETagAsync(org, finding.Id);
        var change = JsonSerializer.Serialize(new { assigneeId = technician.EntraUserId,
            dueAt = host.Clock.GetUtcNow().AddMinutes(-1), workflowState = "in_progress" });
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.SendAsync(HttpMethod.Patch, path, change, null, ifMatch: version)).Status);
        Assert.Equal(HttpStatusCode.OK, (await technician.SendAsync(HttpMethod.Patch, path, change, "Finding", ifMatch: version)).Status);
        Assert.Equal(HttpStatusCode.PreconditionFailed, (await technician.SendAsync(HttpMethod.Patch, path, change, null, ifMatch: version)).Status);
        var mine = await technician.GetAsync("/api/v1/findings?assignedTo=me&overdue=true", "FindingPage");
        Assert.Equal(finding.Id, Assert.Single(mine.Body.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());
        Assert.Empty((await host.Admin.GetAsync("/api/v1/findings?assignedTo=me", "FindingPage")).Body.GetProperty("items").EnumerateArray());
        Assert.Equal(HttpStatusCode.NotFound,
            (await technician.GetAsync($"/api/v1/organizations/{other}/findings/{finding.Id}")).Status);

        // The technician's work state does not clear security findings; a later source observation does.
        await host.MoveToAsync(2026, 10, 11, 20);
        tenant.Users[tenant.Users.IndexOf(user)] = user with { Methods = ["fido2"] };
        await host.CollectAsync(org);
        Assert.Equal("resolved", Assert.Single(await host.FindingsAsync(org, "M365-001")).TechnicalState);
        Assert.Contains("resolved/source_change", await host.EventsAsync(org, "M365-001"));

        await host.MoveToAsync(2026, 10, 12, 9);
        var report = await host.Admin.PostAsync($"/api/v1/organizations/{org}/reports", new {
            periodStart = "2026-10-04T22:00:00Z", periodEnd = "2026-10-11T22:00:00Z", format = "html", kind = "weekly" }, "Report");
        Assert.Equal(HttpStatusCode.Accepted, report.Status);
        await host.RunJobsAsync();
        var reportFile = await host.Admin.DownloadAsync($"/api/v1/organizations/{org}/reports/{report.Body.GetProperty("id").GetGuid()}/download");
        Assert.Equal(HttpStatusCode.OK, reportFile.Status);
        Assert.Contains("Local pilot AS", reportFile.Text);
        Assert.DoesNotContain("Separate customer AS", reportFile.Text);

        var exported = await host.Admin.PostAsync($"/api/v1/organizations/{org}/exports",
            new { idempotencyKey = Guid.NewGuid() }, "OrganizationExport");
        Assert.Equal(HttpStatusCode.Accepted, exported.Status);
        await host.RunJobsAsync();
        var exportPath = $"/api/v1/organizations/{org}/exports/{exported.Body.GetProperty("id").GetGuid()}/download";
        reader = await host.SignInAsync("Reader");
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.DownloadAsync(exportPath)).Status);
        var file = await host.Admin.DownloadAsync(exportPath);
        Assert.Equal(HttpStatusCode.OK, file.Status);
        using var zip = new ZipArchive(new MemoryStream(file.Body));
        using var manifest = JsonDocument.Parse(await ReadAsync(zip, "manifest.json"));
        Assert.Equal(org, manifest.RootElement.GetProperty("organizationId").GetGuid());
        foreach (var entry in manifest.RootElement.GetProperty("files").EnumerateArray())
        {
            var content = await ReadAsync(zip, entry.GetProperty("path").GetString()!);
            Assert.Equal(entry.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(content)));
        }
        using var organization = JsonDocument.Parse(await ReadAsync(zip, "data/organization.jsonl"));
        Assert.Equal(org, organization.RootElement.GetProperty("id").GetGuid());
        Assert.Single(await host.AuditAsync(org, "organization_export.download"));
    }

    private static async Task<byte[]> ReadAsync(ZipArchive zip, string name)
    {
        await using var source = zip.GetEntry(name)!.Open();
        using var target = new MemoryStream();
        await source.CopyToAsync(target, TestContext.Current.CancellationToken);
        return target.ToArray();
    }
}
