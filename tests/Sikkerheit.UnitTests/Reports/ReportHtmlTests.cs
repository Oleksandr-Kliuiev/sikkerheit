using System.Text.RegularExpressions;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>The report HTML: self-contained, escaped, one language; labels exist for every closed value.</summary>
public sealed class ReportHtmlTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-10-04T22:00:00Z");
    private static readonly DateTimeOffset End = DateTimeOffset.Parse("2026-10-11T22:00:00Z");

    private static ReportSnapshot Snapshot(string language, string organization = "Fjord AS", string? reason = "Kompenserende tiltak",
        string checkId = "M365-001", string subjectName = "kari@fjord.example")
    {
        var subject = new ReportSubject("user", Guid.NewGuid().ToString(), subjectName);
        var tenant = new ReportSubject("tenant", Guid.NewGuid().ToString(), null);
        var finding = Guid.NewGuid();
        var coverage = new CoverageResult(End, 2, 10, 6, 3, 1, 0, 0, 2, 1, 0, 0.9, 6.0 / 9, 0.1, 10, 9, 0.9, []);
        return new ReportSnapshot(8, Guid.NewGuid(), Guid.NewGuid(), organization, "Europe/Oslo",
            language, "2026-W41", Start, End, End.AddHours(8), [1, 2],
            new ReportConnection("active", Guid.NewGuid(), "Fjord AS", "fjord.example", false, End.AddHours(-3)),
            new ReportLastRun("partial", null, End.AddHours(-3),
                Catalog.GraphModules.Select(m => new ReportModule(m, m == "conditional_access" ? "license_missing" : "available")).ToList()),
            [new ReportRunCount("completed", null, 6), new ReportRunCount("failed", "temporary_error", 1)],
            [
                new ReportEvent(finding, checkId, subject, "opened", "source_change", "warning", Start.AddDays(1)),
                new ReportEvent(Guid.NewGuid(), "M365-003", tenant, "resolved", "source_change", "critical", Start.AddDays(2)),
                new ReportEvent(Guid.NewGuid(), "M365-005", tenant, "policy_changed", "policy_change", "warning", Start.AddDays(3)),
                new ReportEvent(Guid.NewGuid(), "M365-001", subject, "subject_retired", "source_change", "warning", Start.AddDays(4)),
            ],
            [
                new ReportOpenFinding(finding, checkId, subject, "warning", "risk_accepted", Start.AddDays(1), true),
                new ReportOpenFinding(Guid.NewGuid(), "M365-002", subject, "critical", "in_progress", Start.AddDays(-20), false),
            ],
            [new ReportDecision(finding, checkId, subject, "risk_accepted", reason, End.AddDays(60), "Ola Tekniker", Start.AddDays(2), true)],
            [new ReportUnavailable("M365-003", "license_missing", 1), new ReportUnavailable("M365-001", null, 2)],
            coverage, DetailsExpired: true);
    }

    [Theory]
    [InlineData("nb", "Sikkerhetsrapport", "Aksepterte risikoer")]
    [InlineData("nn", "Sikkerheitsrapport", "Aksepterte risikoar")]
    [InlineData("en", "Security report", "Accepted risks")]
    public void Renders_every_section_in_one_language(string language, string title, string accepted)
    {
        var html = ReportHtml.Render(Snapshot(language));
        Assert.StartsWith($"<!doctype html>\n<html lang=\"{language}\">", html, StringComparison.Ordinal);
        Assert.Contains(title, html, StringComparison.Ordinal);
        Assert.Contains(accepted, html, StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
        Assert.Contains("@media print", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        // The only image is the embedded logo: no file or network source.
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(html, "src=", System.Text.RegularExpressions.RegexOptions.IgnoreCase));
        Assert.Contains("<img class=\"logo\" src=\"data:image/png;base64,", html, StringComparison.Ordinal);
        Assert.Contains("alt=\"Vardahei IT\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("href=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("://", html, StringComparison.Ordinal);
        // A report delivered as v8 keeps its percentages.
        Assert.Matches(language == "en" ? @"90\.0%" : @"90,0(&#xA0;|\u00A0)%", html);
    }

    [Fact]
    public void Untrusted_text_is_escaped_and_bidi_controls_are_replaced()
    {
        var html = ReportHtml.Render(Snapshot("nb", organization: "<img src=x onerror=alert(1)>",
            reason: "</td><script>alert(1)</script>\u202Egnp.exe", subjectName: "\"><svg onload=alert(1)>"));
        Assert.DoesNotContain("<img src=x", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<svg", html, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("\uFFFDgnp.exe", html, StringComparison.Ordinal);
    }

    [Fact]
    public void A_check_without_texts_in_the_language_is_a_missing_translation()
    {
        Assert.Empty(ReportHtml.MissingTranslations(Snapshot("nn")));
        Assert.Equal(["M365-999"], ReportHtml.MissingTranslations(Snapshot("nn", checkId: "M365-999")));
    }

    [Theory]
    [InlineData("nb", "Vurdering av Microsoft 365 er slått av")]
    [InlineData("nn", "Vurdering av Microsoft 365 er slått av")]
    [InlineData("en", "Microsoft 365 assessment is disabled")]
    public void Informational_details_are_visible_without_turning_facts_into_results(string language, string notice)
    {
        var snapshot = Snapshot(language) with {
            M365AssessmentDisabled = true,
            InformationalChecks = Enumerable.Range(1, 6).Select(n => new ReportInformation($"M365-00{n}",
                new ReportSubject("user", "internal-key", "<script>test</script>\u202E"), End.AddHours(-3),
                "Recorded <b>fact</b>, no assessment")).ToList(),
        };
        var html = ReportHtml.Render(snapshot);
        Assert.Contains(notice, html, StringComparison.Ordinal);
        Assert.All(snapshot.InformationalChecks, row => Assert.Contains(row.CheckId, html, StringComparison.Ordinal));
        Assert.Contains("Recorded &lt;b&gt;fact&lt;/b&gt;, no assessment", html, StringComparison.Ordinal);
        var informationalSection = html.Split("<section class=\"informational-checks\">")[1].Split("</section>")[0];
        Assert.Contains(Sikkerheit.Host.Assessment.CheckNames.Name("M365-004", language), informationalSection, StringComparison.Ordinal);
        Assert.DoesNotContain("Eldre autentisering er ikke blokkert", informationalSection, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("\u202E", html, StringComparison.Ordinal);
        Assert.DoesNotContain("class=\"card good\"", html, StringComparison.Ordinal);
        Assert.Contains("sev-critical", html, StringComparison.Ordinal); // Earlier findings remain visible.
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        Assert.Equal(16, ReportSnapshot.CurrentVersion);
        var output = Environment.GetEnvironmentVariable("SIKKERHEIT_INFORMATIONAL_REPORT_ROOT");
        if (output is not null) File.WriteAllText(Path.Combine(output, "m365-" + language + ".html"), html);
    }

    [Fact]
    public void Old_snapshots_and_mixed_assessment_do_not_claim_assessment_is_disabled()
    {
        foreach (var disabled in new bool?[] { null, false })
        {
            var snapshot = Snapshot("en") with { SnapshotVersion = 1, M365AssessmentDisabled = disabled };
            Assert.DoesNotContain("Microsoft 365 assessment is disabled", ReportHtml.Render(snapshot), StringComparison.Ordinal);
        }
        var information = new ReportInformation("M365-999", new ReportSubject("tenant", "id", null), End, "Unknown");
        Assert.Equal(["M365-999"], ReportHtml.MissingTranslations(Snapshot("en") with { InformationalChecks = [information] }));
    }

    [Fact]
    public void Stored_version_one_snapshot_without_the_new_fields_still_renders()
    {
        var node = System.Text.Json.JsonSerializer.SerializeToNode(Snapshot("en") with { SnapshotVersion = 1 })!.AsObject();
        node.Remove("InformationalChecks"); node.Remove("M365AssessmentDisabled");
        var old = System.Text.Json.JsonSerializer.Deserialize<ReportSnapshot>(node.ToJsonString())!;
        Assert.Null(old.InformationalChecks);
        Assert.Null(old.M365AssessmentDisabled);
        Assert.Contains("Security report", ReportHtml.Render(old), StringComparison.Ordinal);
    }

    [Fact]
    public void Labels_cover_every_closed_value_the_report_shows()
    {
        var keys = Catalog.ReasonCodes.Select(r => "reason." + r)
            .Concat(Catalog.GraphModules.Select(m => "module." + m))
            .Concat(Catalog.CapabilityStatuses.Select(c => "capability." + c))
            .Concat(Catalog.WorkflowStates.Select(w => "workflow." + w))
            .Concat(new[] { "not_connected", "consent_pending", "active", "disconnected" }.Select(c => "connection." + c))
            .Concat(new[] { "queued", "running", "completed", "partial", "failed" }.Select(s => "run." + s))
            .Concat(new[] { "consent_missing", "tenant_mismatch", "credential_error", "cancelled", "run_timeout", "temporary_error" }
                .Select(f => "runFailure." + f))
            .Concat(new[] { "opened", "reopened", "resolved", "policy_changed", "subject_retired" }.Select(e => "event." + e))
            .Concat(["severity.critical", "severity.warning", "reason.none"]);
        Assert.All(keys, key => Assert.True(ReportTexts.Has(key), key));
        Assert.All(ReportTexts.Keys, key => Assert.All(Catalog.Languages,
            language => Assert.False(string.IsNullOrWhiteSpace(ReportTexts.Get(key, language)), key + "/" + language)));
    }

    [Theory]
    [InlineData("nb")]
    [InlineData("nn")]
    [InlineData("en")]
    public void The_portal_stays_strict_and_print_has_its_own_document_policy(string language)
    {
        var html = ReportHtml.Render(Snapshot(language));
        var block = Assert.Single(Regex.Matches(html, "<style>(.*?)</style>", RegexOptions.Singleline)).Groups[1].Value;
        Assert.DoesNotContain("\r", block, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"<[^>]*\sstyle\s*=", html);
        var directives = SecurityHeadersMiddleware.PortalPolicy.Split(';', StringSplitOptions.TrimEntries);
        Assert.Equal("style-src 'self'", Assert.Single(directives, d => d.StartsWith("style-src ", StringComparison.Ordinal)));
        Assert.Equal("script-src 'self'", Assert.Single(directives, d => d.StartsWith("script-src ", StringComparison.Ordinal)));
        Assert.DoesNotContain("unsafe-inline", SecurityHeadersMiddleware.PortalPolicy, StringComparison.Ordinal);
        Assert.Contains("sandbox allow-same-origin allow-modals; default-src 'none'", ReportEndpoints.PrintContentSecurityPolicy, StringComparison.Ordinal);
        Assert.DoesNotContain("allow-scripts", ReportEndpoints.PrintContentSecurityPolicy, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("en")] [InlineData("nb")] [InlineData("nn")]
    public void Software_risk_details_escape_values_show_staleness_and_keep_digests_in_the_snapshot(string language)
    {
        var hash = new string('c', 64);
        var snapshot = Snapshot(language) with { SoftwareRisks = [new(Guid.NewGuid(), new("device", "synthetic", "<script>device</script>"),
            Start, "fail", "critical", false, "CISA KEV CVE-2026-12345 <script>source</script>", "fresh", "2026.10.29", hash)] };
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("software-risks", html, StringComparison.Ordinal);
        Assert.Contains(ReportTexts.Get("softwareRisk.stale", language), System.Net.WebUtility.HtmlDecode(html), StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;device&lt;/script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain(hash, html, StringComparison.Ordinal);
        Assert.Contains(hash, System.Text.Json.JsonSerializer.Serialize(snapshot), StringComparison.Ordinal);
        Assert.DoesNotContain("software-risks", ReportHtml.Render(snapshot with { SnapshotVersion = 4, SoftwareRisks = null }), StringComparison.Ordinal);
    }
}
