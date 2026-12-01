using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ExternalReportSnapshotTests
{
    [Fact]
    public void Snapshot_manifest_keeps_exact_digests_but_never_authentication_material_or_unlisted_data()
    {
        var manifest = ExternalReportSources.PublicManifest(JsonSerializer.Serialize(new
        {
            schemaVersion = "sikkerheit-managed-execution-v1", executionBinding = "binding-digest",
            runnerId = "qualified-runner", imageId = "immutable-image", approvalSha256 = "approval-digest",
            jobId = Guid.NewGuid(), token = 42, digest = "report-digest", dnsRequests = 3, policyRequests = 1, normalizations = 2,
            raw = "private-record", key = "private-key",
            receipts = new[] { new { requestId = Guid.NewGuid(), requestSha256 = "request-digest", outputSha256 = "output-digest",
                imageId = "immutable-image", executionBinding = "binding-digest", executionMode = "managed", signature = "private-signature" } },
        }));
        Assert.NotNull(manifest); var raw = manifest.Value.GetRawText();
        Assert.DoesNotContain("private-", raw, StringComparison.Ordinal); Assert.DoesNotContain("token", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("signature", raw, StringComparison.Ordinal); Assert.Contains("request-digest", raw, StringComparison.Ordinal);
        Assert.Contains("output-digest", raw, StringComparison.Ordinal); Assert.Equal(3, manifest.Value.GetProperty("dnsRequests").GetInt32());
        Assert.Null(ExternalReportSources.PublicManifest(null));
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Version_four_roundtrip_preserves_assessed_source_and_stale_display_without_exposing_identifiers(string language)
    {
        var snapshot = Snapshot(language); var raw = JsonSerializer.Serialize(snapshot, ApiJson.Options);
        var saved = JsonSerializer.Deserialize<ReportSnapshot>(raw, ApiJson.Options)!;
        var html = ReportHtml.Render(saved);
        Assert.Equal(html, ReportHtml.Render(snapshot)); Assert.Empty(ReportHtml.MissingTranslations(saved));
        Assert.Contains(ReportTexts.Get("external.outcome.stale", language), html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("external.staleNote", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain("Retained explanation", html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("domain.value.managed_runner", language), html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("external.boundary", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", html, StringComparison.Ordinal);
        Assert.Contains("private-tool-digest", raw, StringComparison.Ordinal);
        var old = JsonSerializer.SerializeToNode(saved, ApiJson.Options)!.AsObject();
        old["snapshotVersion"] = 3; old.Remove("externalEvidence");
        var legacy = JsonSerializer.Deserialize<ReportSnapshot>(old.ToJsonString(), ApiJson.Options)!;
        Assert.Null(legacy.ExternalEvidence); Assert.DoesNotContain("external-assessments", ReportHtml.Render(legacy), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("informational")][InlineData("inactive")][InlineData("history")]
    public void Assessed_html_never_shows_informational_inactive_or_historical_results_as_current(string variant)
    {
        var snapshot = Snapshot("en"); var evidence = Assert.Single(snapshot.ExternalEvidence!);
        snapshot = snapshot with
        {
            ExternalEvidence = [evidence with { Mode = variant == "informational" ? "informational" : "assessed", LatestAtEnd = variant != "history" }],
            Coverage = snapshot.Coverage with { Rows = variant == "inactive" ? [] : snapshot.Coverage.Rows },
        };
        Assert.DoesNotContain("external-assessments", ReportHtml.Render(snapshot), StringComparison.Ordinal);
    }

    private static ReportSnapshot Snapshot(string language)
    {
        var at = DateTimeOffset.Parse("2026-10-29T12:00:00Z");
        var subject = new ReportSubject("domain", "private-asset", "example.test");
        var evidence = JsonSerializer.SerializeToElement(new { toolVersion = "6.0.4", toolSha256 = "private-tool-digest",
            sourceKind = "managed_runner", checkStatus = "observed", dkimStatus = "not_checked",
            facts = new { recordPresent = true, valid = true, lookupCount = 1, allAction = "fail" } });
        var basis = new ReportExternalEvidence(Guid.NewGuid(), "DNS-001", subject, "assessed", "pass", null, null,
            2, 3, "1.0.5", at.AddDays(-4), at.AddDays(-4), "Retained explanation", "Review approved senders.", "available",
            "private-binding", true, false, evidence, "source_details_expired", null);
        var coverage = new CoverageResult(at, 3, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, null, 1, 1, 0, 0,
            [new("domain", subject.Key, subject.Name, "DNS-001", "required", "pass", null, null, basis.ObservedAt, false, false, true)]);
        return new(4, Guid.NewGuid(), Guid.NewGuid(), "Synthetic", "Europe/Oslo", language, "2026-W44", at.AddDays(-7), at,
            at, [2, 3], new("not_connected", null, null, null, null, null), null, [], [], [], [], [], coverage, false,
            ExternalEvidence: [basis]);
    }
}
