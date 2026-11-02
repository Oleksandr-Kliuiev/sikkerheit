using System.Text.Json;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

public sealed class DomainReportFactsTests
{
    [Theory]
    [InlineData("nb")][InlineData("nn")][InlineData("en")]
    public void Saved_facts_keep_provenance_and_sampling_but_drop_raw_records_hashes_and_scope_ids(string language)
    {
        var evidence = JsonSerializer.Serialize(new
        {
            sourceKind = "operator_provided", checkStatus = "observed", dkimStatus = "not_checked", toolVersion = "6.0.4",
            scopeId = "private-scope", raw = "private-record", sourceBinding = "private-binding",
            facts = new { recordPresent = true, valid = true, policy = "reject", legacyPercentage = new { valid = true, value = 25 } },
        });
        var rows = NativeReportFacts.Read("DNS-002", evidence, language);
        Assert.Contains(rows, row => row.Label == ReportTexts.Get("fact.domainProvenance", language) &&
            row.Value == ReportTexts.Get("domain.value.operator_provided", language));
        Assert.Contains(rows, row => row.Label == ReportTexts.Get("fact.domainPercentageShare", language) && row.Value == "25");
        Assert.DoesNotContain(rows, row => row.Label.Contains("Legacy", StringComparison.Ordinal));
        // Facts read again for an assessed result in a snapshot before v7 keep the labels that report was delivered with.
        Assert.Contains(NativeReportFacts.Read("DNS-002", evidence, language, legacyLabels: true),
            row => row.Label == ReportTexts.Get("fact.domainPercentage", language) && row.Value == "25");
        Assert.Contains(rows, row => row.Value == ReportTexts.Get("domain.value.not_checked", language));
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(rows), StringComparison.Ordinal);
        Assert.DoesNotContain(rows, row => row.Label.StartsWith("fact.", StringComparison.Ordinal) || row.Value.StartsWith("domain.", StringComparison.Ordinal));
    }

    [Fact]
    public void Monthly_domain_checks_have_a_separate_family_and_never_count_as_computers()
    {
        var at = DateTimeOffset.Parse("2026-10-29T12:00:00Z");
        var coverage = new CoverageResult(at, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 100, 100, 0, null, null, null,
            [new("domain", "asset", "example.test", "DNS-001", "required", "pass", null, null, at, true, true, true)]);
        var date = new DateOnly(2026, 10, 29);
        var day = MonthlyReport.Compact(new(date, coverage));
        Assert.Equal("ok", day.States!["domain_dns"]); Assert.False(day.States.ContainsKey("other_pc"));
        Assert.Equal(0, day.Devices); Assert.Equal("domain_dns", Assert.Single(MonthlyReport.Grid([day], new DateOnly(2026, 10, 1))).Family);
    }
}
