using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalDomainReportTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-25T23:00:00Z");
    private static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-11-01T23:00:00Z");

    [Theory]
    [InlineData("nb", "weekly")][InlineData("nn", "weekly")][InlineData("en", "weekly")][InlineData("en", "monthly")]
    public async Task Ready_report_keeps_failure_fix_source_and_manifests_after_new_policy_run_and_retention(string language, string kind)
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(); var failedRun = await f.RunAsync();
        var failed = (await f.StateAsync()).Assessments["DNS-001"];
        f.Runner.SpfFacts = null; var fixedRun = await f.RunAsync();
        var fixedAssessment = (await f.StateAsync()).Assessments["DNS-001"];
        var report = await ReadyAsync(f, language, kind);
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!;
        Assert.Equal(ReportSnapshot.CurrentVersion, snapshot.SnapshotVersion);
        var failure = Assert.Single(snapshot.ExternalEvidence!, e => e.AssessmentId == failed.Id);
        var fix = Assert.Single(snapshot.ExternalEvidence!, e => e.AssessmentId == fixedAssessment.Id);
        Assert.True(failure.LastConfirmedFail); Assert.False(failure.LatestAtEnd); Assert.Equal("fail", failure.Result);
        Assert.True(fix.LatestAtEnd); Assert.Equal("pass", fix.Result);
        Assert.Equal((failedRun, fixedRun), (failure.Source!.RunId, fix.Source!.RunId));
        Assert.Equal(failed.SourceBinding, failure.SourceBinding); Assert.Equal(fixedAssessment.RuleVersion, fix.RuleVersion);
        Assert.Equal(failed.ObservedAt, failure.ObservedAt); Assert.Equal(failed.EvaluatedPolicyVersion, failure.EvaluatedPolicyVersion);
        Assert.Contains(snapshot.Events, e => e.EventType == "opened" && e.AssessmentId == failure.AssessmentId);
        Assert.Contains(snapshot.Events, e => e.EventType == "resolved" && e.AssessmentId == fix.AssessmentId);
        foreach (var value in new[] { failure, fix })
        {
            Assert.Equal("available", value.SourceDetails); Assert.Equal("managed_runner", value.Source!.SourceKind);
            Assert.Equal("checkdmarc", value.Source.Adapter); Assert.Equal("sikkerheit-external-result-v1", value.Source.ReportSchemaVersion);
            Assert.Equal(new string('a', 64), value.Evidence!.Value.GetProperty("toolSha256").GetString());
            Assert.NotNull(value.Source.Execution); Assert.NotNull(value.Source.Execution.Manifest);
            var manifest = value.Source.Execution.Manifest!.Value;
            Assert.Equal(value.Source.ReportSha256, manifest.GetProperty("digest").GetString());
            Assert.NotEmpty(manifest.GetProperty("receipts").EnumerateArray());
            Assert.False(manifest.TryGetProperty("token", out _));
            Assert.All(manifest.GetProperty("receipts").EnumerateArray(), receipt => Assert.False(receipt.TryGetProperty("signature", out _)));
        }
        var service = f.Api.Factory.Services.GetRequiredService<ReportService>();
        var originalHtml = await service.ContentAsync(report, Ct); var originalCsv = ReportService.CsvContent(report);
        // Different live state after publication must not leak into the old snapshot or a lost-file repair.
        await NewManagedRunAsync(f); await f.PolicyAsync(active: false); await f.DrainAsync();
        f.Advance(TimeSpan.FromDays(100));
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            Assert.True(await ExternalData.PurgeRunsAsync(db, new(f.Now, f.Now.AddDays(-90), f.Now.AddMonths(-12)), Ct) >= 2);
            await db.CommitAsync(Ct);
        }
        var files = f.Api.Factory.Services.GetRequiredService<IFileStore>();
        await files.DeleteAsync(FileContainers.Reports, report.BlobKey!, Ct);
        Assert.Equal(originalHtml, await service.ContentAsync(report, Ct)); Assert.Equal(originalCsv, ReportService.CsvContent(report));
        await using var savedDb = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var saved = await savedDb.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == report.Id, Ct);
        Assert.Equal(report.Snapshot, saved.Snapshot); Assert.Equal(report.Summary, saved.Summary);
        var reader = await StaffClient.SignInAsync(f.Api.Factory, "Reader");
        Assert.Equal(originalHtml, (await reader.DownloadAsync(f.Api.OrganizationPath + $"/reports/{report.Id}/download")).Body);
    }

    [Fact]
    public async Task Expired_execution_details_and_informational_mode_remain_explicit_in_the_saved_basis()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); await f.RunAsync();
        await f.PolicyAsync(informational: true); await f.DrainAsync();
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            // Emulates the source-retention boundary before observation cleanup in its own owner module.
            Assert.True(await ExternalData.PurgeRunsAsync(db, new(f.Now, f.Now.AddSeconds(1), f.Now.AddMonths(-12)), Ct) > 0);
            await db.CommitAsync(Ct);
        }
        var report = await ReadyAsync(f, "en"); var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!;
        var spf = Assert.Single(snapshot.ExternalEvidence!, e => e.CheckId == "DNS-001" && e.LatestAtEnd);
        Assert.Equal("informational", spf.Mode); Assert.Null(spf.Result); Assert.NotNull(spf.Evidence); Assert.Null(spf.Source);
        Assert.Equal("source_details_expired", spf.SourceDetails);
        Assert.DoesNotContain("external-assessments", ReportHtml.Render(snapshot), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_in_new_scope_preserves_the_original_confirmed_risk_basis_and_nulls_missing_sources()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(); var fail = await f.RunAsync(); f.Runner.SpfFacts = null;
        var newerScope = await f.NewScopeAsync(); var other = await f.RunAsync(newerScope);
        var report = await ReadyAsync(f, "en"); var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!;
        Assert.Single(snapshot.OpenAtEnd, e => e.CheckId == "DNS-001");
        var spf = snapshot.ExternalEvidence!.Where(e => e.CheckId == "DNS-001").ToArray();
        Assert.Equal(fail, Assert.Single(spf, e => e.LastConfirmedFail).Source!.RunId);
        var latest = Assert.Single(spf, e => e.LatestAtEnd); Assert.Equal("unknown", latest.Result); Assert.Equal(other, latest.Source!.RunId);
        Assert.NotEqual(spf[0].SourceBinding, spf[1].SourceBinding);
        Assert.All(snapshot.ExternalEvidence!.Where(e => e.CheckId == "DNS-005"), e =>
        { Assert.Equal("unknown", e.Result); Assert.Null(e.Evidence); Assert.Null(e.Source); Assert.Equal("no_evidence", e.SourceDetails); });
        await using var foreign = await f.Scopes.OrganizationAsync(Guid.NewGuid(), Ct);
        Assert.Empty(await ExternalReportSources.ReadAsync(foreign, new[] { fail, other }, Ct));
        Assert.Empty(await Sikkerheit.Host.Assessment.Assessments.ExternalReportBasisAsync(foreign, f.Api.Org, Start, End, "en", Ct));
    }

    [Theory]
    [InlineData(false)][InlineData(true)]
    public async Task Operator_results_and_failed_managed_attempts_are_never_promoted_to_verified_sources(bool cancelled)
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        if (cancelled)
        {
            await f.RunAsync(); var id = await f.QueueAsync();
            Assert.Equal(HttpStatusCode.OK, (await f.Api.Technician.SendAsync(HttpMethod.Post, f.Api.Path + $"/runs/{id}/cancel", null, "ExternalExecution")).Status);
            await f.DrainAsync();
        }
        else
        {
            var imported = f.Api.Report(); imported["toolVersion"] = "6.0.4";
            Assert.Equal(HttpStatusCode.OK, (await f.Api.ImportAsync(imported)).Status);
        }
        var report = await ReadyAsync(f, "en"); var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!;
        var spf = Assert.Single(snapshot.ExternalEvidence!, e => e.CheckId == "DNS-001" && e.LatestAtEnd);
        Assert.Equal("unknown", spf.Result); Assert.Null(spf.Source!.Execution?.Manifest);
        Assert.Equal(cancelled ? null : "operator_provided", spf.Source.SourceKind);
        Assert.Equal(cancelled ? "cancelled" : "completed", spf.Source.RunState);
    }

    private static async Task<Report> ReadyAsync(ExternalDomainFixture f, string language, string kind = "weekly")
    {
        var start = kind == "monthly" ? DateTimeOffset.Parse("2026-09-30T22:00:00Z") : Start;
        var end = kind == "monthly" ? DateTimeOffset.Parse("2026-10-31T23:00:00Z") : End;
        f.Api.Factory.Clock.Freeze(end.AddHours(8));
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            await ReportRequests.QueueAsync(db, new Organization { Id = f.Api.Org, Timezone = "Europe/Oslo", ReportLanguage = language },
                start, end, f.Api.Admin.EntraUserId, f.Now, Ct, kind);
            await db.CommitAsync(Ct);
        }
        await f.DrainAsync(); await using var read = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var row = await read.Db.Reports.AsNoTracking().SingleAsync(r => r.OrganizationId == f.Api.Org && r.Language == language, Ct);
        Assert.Equal("ready", row.State); return row;
    }

    private static async Task NewManagedRunAsync(ExternalDomainFixture f)
    {
        var admin = await StaffClient.SignInAsync(f.Api.Factory, "Admin");
        var response = await admin.PostAsync(f.Api.Path + "/scopes", new { idempotencyKey = Guid.NewGuid(), assetId = f.Api.Asset,
            assetRevision = 1, profileId = f.Api.Profile, profileRevision = 1, authorizedFrom = UtcTimeConverter.Format(f.Now),
            expiresAt = UtcTimeConverter.Format(f.Now.AddDays(1)), authorityReference = "post-report-synthetic" }, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, response.Status); f.BroadSpf();
        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsync(f.Api.Path + "/managed-runs", new { id = Guid.NewGuid(),
            scopeId = response.Body.GetProperty("id").GetGuid(), scopeRevision = 1 }, "ExternalRun")).Status);
        await f.DrainAsync();
    }
}
