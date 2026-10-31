using System.Text.Json;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Reports;

if (args.Length != 1) throw new ArgumentException("Expected a fresh local output directory");
var output = Path.GetFullPath(args[0]);
if (Directory.Exists(output)) throw new ArgumentException("Fresh directory required");
Directory.CreateDirectory(output);
var at = DateTimeOffset.Parse("2026-11-01T23:00:00Z");
var observed = at.AddHours(-25);
var ids = DomainAssessment.SourceChecks.Keys.ToArray();
foreach (var language in Texts.Languages)
{
    var rows = ids.Select(id => new ReportInformation(id, new("domain", "private-domain-key", "synthetic.example.test"), observed,
        Texts.InformationalExplanation(JsonSerializer.Serialize(new { explanation = id == "DNS-005" ? "domain.unavailable" : "domain.incomplete" }), language),
        NativeReportFacts.Read(id, JsonSerializer.Serialize(new
        {
            sourceKind = id == "DNS-002" ? "operator_provided" : "managed_runner",
            checkStatus = id == "DNS-005" ? "unsupported" : "observed", dkimStatus = "not_checked", toolVersion = "6.0.4",
            runId = "private-run-key", raw = "private-raw-record", facts = Facts(id),
        }), language))).ToArray();
    var coverageRows = ids.Select(id => new CoveragePair("domain", "private-domain-key", "synthetic.example.test", id,
        "informational", null, null, id == "DNS-005" ? "partial_data" : null, observed, false, false, true)).ToList();
    var basis = ids.Select(id =>
    {
        var subject = new ReportSubject("domain", "private-verified-asset", "verified.example.test");
        var result = id switch { "DNS-001" => "fail", "DNS-003" or "DNS-004" => "pass", _ => "unknown" };
        var time = id == "DNS-004" ? at.AddDays(-4) : observed;
        coverageRows.Add(new("domain", subject.Key, subject.Name, id, "required", result,
            result == "fail" ? "warning" : null, result == "unknown" ? "partial_data" : null, time,
            id is "DNS-001" or "DNS-003", true, true));
        var evidence = JsonSerializer.SerializeToElement(new { sourceKind = id == "DNS-002" ? "operator_provided" : "managed_runner",
            checkStatus = id == "DNS-005" ? "unsupported" : "observed", toolVersion = "6.0.4", dkimStatus = "not_checked",
            toolSha256 = "private-tool-digest", sourceBinding = "private-source-binding", facts = Facts(id) });
        return new ReportExternalEvidence(Guid.NewGuid(), id, subject, "assessed", result, result == "fail" ? "warning" : null,
            result == "unknown" ? "partial_data" : null, 2, 2, "1.0.5", time, time,
            Texts.Explanation(JsonSerializer.Serialize(new { explanation = result == "fail" ? "domain.spf_broad" :
                result == "pass" ? "domain.pass" : "domain.unavailable" }), language), Texts.Recommendation(id, language),
            "available", "private-source-binding", true, result == "fail", evidence, "source_details_expired", null);
    }).ToArray();
    var coverage = new CoverageResult(at, 2, 5, 1, 1, 1, 2, 0, 5, 0, 0, .4, .5, .2, 5, 2, .4, coverageRows);
    var findingId = Guid.NewGuid(); var failedSubject = basis.Single(row => row.CheckId == "DNS-001").Subject;
    ReportEvent[] events = [new(findingId, "DNS-001", failedSubject, "opened", "source_change", "warning", observed)];
    ReportOpenFinding[] open = [new(findingId, "DNS-001", failedSubject, "warning", "new", observed, true)];
    var snapshot = new ReportSnapshot(4, Guid.NewGuid(), Guid.NewGuid(), "Synthetic external domains", "Europe/Oslo", language,
        "2026-W44", DateTimeOffset.Parse("2026-10-25T23:00:00Z"), at, at.AddHours(8), [2], new("not_connected", null, null, null, null, null), null,
        [], events, open, [], [], coverage, false, rows, ExternalEvidence: basis);
    await WriteAsync("dns-" + language, snapshot);
    var monthEnd = DateTimeOffset.Parse("2026-10-31T23:00:00Z");
    var days = Enumerable.Range(1, 31).Select(day => MonthlyReport.Compact(new(new(2026, 10, day), coverage))).ToArray();
    var trend = MonthlyReport.TrendWindows(TimeZoneInfo.FindSystemTimeZoneById(snapshot.Timezone), monthEnd)
        .Select(w => new MonthlyWeek(w.Key, w.Start, w.End, w.Partial, 0, w.End > observed ? 1 : 0, w.End > observed ? 1 : 0, 0)).ToArray();
    var monthly = new MonthlyReportData(trend, days, [], MonthlyReport.Grid(days, new(2026, 10, 1)), [], 0, 0, new(2026, 10, 1), null);
    await WriteAsync("dns-monthly-" + language, snapshot with { Kind = "monthly", IsoWeek = "2026-10",
        PeriodStart = DateTimeOffset.Parse("2026-09-30T22:00:00Z"), PeriodEnd = monthEnd, Monthly = monthly });
}
Console.WriteLine(JsonSerializer.Serialize(new { output, languages = Texts.Languages, syntheticOnly = true }));

async Task WriteAsync(string name, ReportSnapshot snapshot)
{
    var html = ReportHtml.Render(snapshot);
    if (ReportHtml.MissingTranslations(snapshot).Count != 0 || html.Contains("private-", StringComparison.Ordinal))
        throw new InvalidOperationException("Report translation or minimization failed");
    await File.WriteAllTextAsync(Path.Combine(output, name + ".html"), html);
    await File.WriteAllTextAsync(Path.Combine(output, name + ".snapshot.json"), JsonSerializer.Serialize(snapshot));
}

static object? Facts(string id) => id switch
{
    "DNS-001" => new { recordPresent = true, valid = true, lookupCount = 1, allAction = "fail",
        authorization = new { complete = false, ipv4PassPrefixMinimum = 0, ipv6PassPrefixMinimum = (int?)null } },
    "DNS-002" => new { recordPresent = true, valid = true, policy = "reject", legacyPercentage = new { valid = true, value = 25 } },
    "DNS-003" => new { policyPresent = true, valid = true, mode = "enforce" },
    "DNS-004" => new { recordPresent = true, valid = true }, _ => null,
};
