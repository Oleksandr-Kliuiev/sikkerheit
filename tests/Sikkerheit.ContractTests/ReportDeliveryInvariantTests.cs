using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Archived report bytes and CSV snapshots stay independent of current portal styles and live customer data.</summary>
[Enforcement("portal_api")]
public sealed class ReportDeliveryInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private ContractHost _host = null!;
    private static readonly ContractSchemas Schemas = new();
    private static CancellationToken Ct => ContractHost.Ct;

    public async ValueTask InitializeAsync()
    {
        _host = await ContractHost.StartAsync(postgres);
        await _host.MoveToAsync(2026, 10, 14, 9);
    }

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private async Task<(Guid Org, Guid Report, string Snapshot, byte[] Html)> StoredAsync(string subject = "Archived PC")
    {
        var org = await _host.OrganizationAsync("Current name");
        var start = DateTimeOffset.Parse("2026-10-04T22:00:00Z");
        var end = DateTimeOffset.Parse("2026-10-11T22:00:00Z");
        var created = await _host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
            new { periodStart = start, periodEnd = end, format = "html", kind = "weekly" }, "Report");
        var id = created.Body.GetProperty("id").GetGuid();
        var snapshot = new ReportSnapshot(ReportSnapshot.CurrentVersion, id, org, "Archived customer", "Europe/Oslo", "nb",
            "2026-W41", start, end, end.AddHours(8), [1], new("not_connected", null, null, null, null, null), null, [],
            [new(Guid.NewGuid(), "WIN-001", new("device", "closed", "Closed-only marker"), "resolved", "source_change", "warning", start)],
            [new(Guid.NewGuid(), "WIN-001", new("device", "archived", subject), "critical", "new", start, true)], [], [],
            new(end, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, []), false);
        var json = JsonSerializer.Serialize(snapshot, ApiJson.Options);
        var html = Encoding.UTF8.GetBytes("<!doctype html><html lang=\"nb\"><head><style>h1 { color: rgb(44, 70, 90); }</style>"
            + "</head><body><h1>Archived report</h1></body></html>");
        var key = ReportService.FileKey(org, "2026-W41", id);
        await _host.Factory.Services.GetRequiredService<IFileStore>().PutAsync(FileContainers.Reports, key, html, ReportService.ContentType, Ct);
        await using var db = await _host.Scopes.OrganizationAsync(org, Ct);
        var row = await db.Db.Reports.SingleAsync(r => r.Id == id, Ct);
        row.Snapshot = json;
        row.BlobKey = key;
        row.State = "ready";
        await db.Db.SaveChangesAsync(Ct);
        await db.CommitAsync(Ct);
        return (org, id, json, html);
    }

    [Theory]
    [InlineData("Admin")]
    [InlineData("Technician")]
    [InlineData("Reader")]
    [Invariant("INV-257")]
    public async Task Archived_styles_print_as_a_separate_audited_document_without_rewriting_the_file(string role)
    {
        var old = await StoredAsync();
        var client = await _host.SignInAsync(role);
        var path = $"/api/v1/organizations/{old.Org}/reports/{old.Report}";
        var printed = await client.DownloadAsync(path + "/print");
        Assert.Equal(HttpStatusCode.OK, printed.Status);
        Assert.Equal(old.Html, printed.Body);
        Assert.Empty(Schemas.ValidateResponseHeaders("printReport", 200, printed.Headers));
        Assert.Equal(ReportEndpoints.PrintContentSecurityPolicy, printed.Headers["Content-Security-Policy"]);
        Assert.Equal("SAMEORIGIN", printed.Headers["X-Frame-Options"]);
        Assert.DoesNotContain("allow-scripts", printed.Headers["Content-Security-Policy"], StringComparison.Ordinal);
        Assert.Equal(old.Html, (await client.DownloadAsync(path + "/download")).Body);
        Assert.Equal(2, (await _host.AuditAsync(old.Org, "report.download")).Count);
        await using var db = await _host.Scopes.OrganizationAsync(old.Org, Ct);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(old.Snapshot),
            JsonNode.Parse((await db.Db.Reports.SingleAsync(r => r.Id == old.Report, Ct)).Snapshot!)));
    }

    [Fact]
    public async Task Print_refuses_foreign_and_unready_reports_and_a_missing_session()
    {
        var old = await StoredAsync();
        var other = await _host.OrganizationAsync();
        Assert.Equal(HttpStatusCode.NotFound,
            (await _host.Admin.DownloadAsync($"/api/v1/organizations/{other}/reports/{old.Report}/print")).Status);
        using var anonymous = StaffClient.Anonymous(_host.Factory);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await anonymous.GetAsync($"/api/v1/organizations/{old.Org}/reports/{old.Report}/print", Ct)).StatusCode);
        var queued = await _host.Admin.PostAsync($"/api/v1/organizations/{other}/reports",
            new { periodStart = "2026-10-05T00:00:00+02:00", periodEnd = "2026-10-12T00:00:00+02:00", format = "html", kind = "weekly" });
        var id = queued.Body.GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.Conflict,
            (await _host.Admin.DownloadAsync($"/api/v1/organizations/{other}/reports/{id}/print")).Status);
    }

    [Fact]
    [Invariant("INV-258")]
    public async Task Csv_contains_only_open_snapshot_rows_and_ignores_live_customer_data()
    {
        var old = await StoredAsync();
        var csv = await _host.Admin.DownloadAsync($"/api/v1/organizations/{old.Org}/reports/{old.Report}/download?format=csv");
        Assert.Equal(HttpStatusCode.OK, csv.Status);
        Assert.Empty(Schemas.ValidateResponseHeaders("downloadReport", 200, csv.Headers));
        Assert.Contains("Archived customer", csv.Text, StringComparison.Ordinal);
        Assert.Contains("Archived PC", csv.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("Current name", csv.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("Closed-only marker", csv.Text, StringComparison.Ordinal);
        Assert.Equal(2, csv.Text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Equal([0xEF, 0xBB, 0xBF], csv.Body[..3]);
        var again = await _host.Admin.DownloadAsync($"/api/v1/organizations/{old.Org}/reports/{old.Report}/download?format=csv");
        Assert.Equal(csv.Body, again.Body);
        var invalid = await _host.Admin.DownloadAsync($"/api/v1/organizations/{old.Org}/reports/{old.Report}/download?format=pdf");
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (invalid.Status, invalid.Code));
    }

    [Fact]
    [Invariant("INV-259")]
    public async Task Csv_neutralizes_a_formula_after_whitespace_and_quotes_multiline_values()
    {
        var old = await StoredAsync("  =1+1;\"danger\"\r\nnext");
        var csv = await _host.Admin.DownloadAsync($"/api/v1/organizations/{old.Org}/reports/{old.Report}/download?format=csv");
        Assert.Contains("\"'  =1+1;\"\"danger\"\"\r\nnext\"", csv.Text, StringComparison.Ordinal);
    }
}
