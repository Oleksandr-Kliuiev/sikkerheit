using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class ServiceReportFactsTests
{
    private const string Private = "private-source-value-must-not-be-rendered";
    private static readonly DateTimeOffset At = DateTimeOffset.Parse("2026-10-30T12:00:00Z");

    private static JsonElement Evidence(string id)
    {
        var facts = JsonNode.Parse(id switch
        {
            "TLS-001" => """{"trusted":true}""", "TLS-002" => """{"matches":false}""",
            "TLS-003" => """{"notAfter":"2026-12-01T12:34:56Z"}""",
            "TLS-004" => """{"tls10":false,"tls11":null,"tls12":true,"tls13":false}""",
            "TLS-005" => """{"weakCipherCount":0}""",
            "SSH-001" => """{"weakAlgorithmCount":2,"hostKeyMinimumBits":null}""",
            _ => """{"matched":true,"evidenceKind":"content"}""",
        })!;
        facts["response"] = Private;
        return JsonSerializer.SerializeToElement(new
        {
            sourceKind = "managed_runner", checkStatus = "observed", toolVersion = "synthetic-1",
            toolSha256 = Private, sourceBinding = Private, subject = Private, request = Private,
            limitations = id == "TLS-005" ? new[] { "gost_engine_unsupported", "client_simulation_not_run" }
                : id.StartsWith("WEB-", StringComparison.Ordinal) ? ["positive_only"] : [], facts,
        });
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Every_service_fact_and_limit_is_localized_without_forwarding_raw_data_or_inventing_unknowns(string language)
    {
        foreach (var id in ServiceControls.Sources.Keys)
        {
            var rows = NativeReportFacts.Read(id, Evidence(id).GetRawText(), language);
            Assert.True(rows.Count >= 4); Assert.All(rows, row => { Assert.NotEmpty(row.Label); Assert.NotEmpty(row.Value); });
            Assert.DoesNotContain(Private, JsonSerializer.Serialize(rows), StringComparison.Ordinal);
        }
        var ssh = NativeReportFacts.Read("SSH-001", Evidence("SSH-001").GetRawText(), language);
        Assert.Equal(ReportTexts.Get("unknownValue", language), Assert.Single(ssh, row => row.Label == ReportTexts.Get("service.fact.hostKeyBits", language)).Value);
        var tls = NativeReportFacts.Read("TLS-005", Evidence("TLS-005").GetRawText(), language);
        Assert.Contains(tls, row => row.Value == ReportTexts.Get("service.limit.gost_engine_unsupported", language));
    }

    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Immutable_v5_service_snapshot_roundtrips_and_keeps_its_own_boundary(string language)
    {
        var subject = new ReportSubject("service", "private-asset-id", "https://service.example:443");
        var evidence = Evidence("TLS-005");
        var basis = new ReportExternalEvidence(Guid.NewGuid(), "TLS-005", subject, "assessed", "pass", null, null,
            2, 3, RuleEngine.RuleVersion, At.AddHours(-1), At, "Measured tested set", "Review the tested set.",
            "available", Private, true, false, evidence, "source_details_expired", null);
        var coverage = new CoverageResult(At, 3, 1, 1, 0, 0, 0, 0, 0, 0, 0, 100, 100, 0, 1, 1, 100,
            [new("service", subject.Key, subject.Name, "TLS-005", "required", "pass", null, null, basis.ObservedAt, true, true, true)]);
        var snapshot = new ReportSnapshot(5, Guid.NewGuid(), Guid.NewGuid(), "Synthetic", "Europe/Oslo", language,
            "2026-W44", At.AddDays(-7), At, At, [2, 3], new("not_connected", null, null, null, null, null), null,
            [], [], [], [], [], coverage, false, ExternalEvidence: [basis]);
        var raw = JsonSerializer.Serialize(snapshot, ApiJson.Options);
        var saved = JsonSerializer.Deserialize<ReportSnapshot>(raw, ApiJson.Options)!;
        var html = ReportHtml.Render(saved);
        Assert.Equal(html, ReportHtml.Render(snapshot)); Assert.Empty(ReportHtml.MissingTranslations(saved));
        Assert.Contains(ReportTexts.Get("service.boundary", language), html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("service.limit.gost_engine_unsupported", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(ReportTexts.Get("external.boundary", language), html, StringComparison.Ordinal);
        Assert.DoesNotContain(Private, html, StringComparison.Ordinal); Assert.Contains(Private, raw, StringComparison.Ordinal);
        var legacy = JsonSerializer.SerializeToNode(saved, ApiJson.Options)!.AsObject(); legacy["snapshotVersion"] = 4;
        legacy.Remove("externalEvidence");
        Assert.DoesNotContain("external-assessments", ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(legacy.ToJsonString(), ApiJson.Options)!), StringComparison.Ordinal);
    }
}
