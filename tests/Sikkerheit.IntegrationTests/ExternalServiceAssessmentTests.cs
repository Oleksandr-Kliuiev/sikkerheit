using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalServiceAssessmentTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] Tls = ["certificate_chain", "certificate_hostname", "certificate_expiry", "tls_protocols", "tls_ciphers"];
    private static readonly string[] Web = ["sikkerheit-directory-index", "sikkerheit-git-head", "sikkerheit-docker-catalog"];

    private static async Task PolicyAsync(ExternalManagedFixture f, bool active = true, bool informational = false)
    {
        await using var db = await f.Scopes.OrganizationAsync(f.Org, Ct);
        var current = await Policies.CurrentAsync(db, Ct);
        var configuration = JsonNode.Parse(current?.Configuration ?? new PolicyRules(new ContractSchemas()).DefaultConfiguration)!;
        var selected = configuration["activeCheckIds"]!.AsArray();
        foreach (var id in ServiceControls.Sources.Keys)
        {
            var old = selected.FirstOrDefault(value => value!.GetValue<string>() == id);
            if (active && old is null) selected.Add(id);
            if (!active && old is not null) selected.Remove(old);
            configuration["checks"]![id]!["assessmentMode"] = informational ? "informational" : "assessed";
        }
        db.Db.PolicyRevisions.Add(new PolicyRevision { OrganizationId = f.Org, Version = (current?.Version ?? 0) + 1,
            EffectiveFrom = f.Clock.GetUtcNow(), CreatedAt = f.Clock.GetUtcNow(), Configuration = configuration.ToJsonString() });
        await db.Db.SaveChangesAsync(Ct);
        await DomainAssessment.RefreshAsync(db, f.Asset, f.Clock.GetUtcNow(), "policy_change", Ct);
        await db.CommitAsync(Ct);
    }

    private static JsonElement[] Checks(ExternalManagedFixture f, bool failing = false) => f.Approval.Checks.Select(check =>
        JsonSerializer.SerializeToElement(new { checkId = check, status = "observed", reasonCode = (string?)null,
            facts = check switch
            {
                "certificate_chain" => JsonSerializer.SerializeToElement(new { trusted = !failing }),
                "certificate_hostname" => JsonSerializer.SerializeToElement(new { matches = true }),
                "certificate_expiry" => JsonSerializer.SerializeToElement(new { notAfter = UtcTimeConverter.Format(f.Clock.GetUtcNow().AddDays(60)) }),
                "tls_protocols" => JsonSerializer.SerializeToElement(new { tls10 = false, tls11 = false, tls12 = true, tls13 = (bool?)null }),
                "tls_ciphers" => JsonSerializer.SerializeToElement(new { weakCipherCount = failing ? 2 : 0 }),
                "ssh_algorithms" => JsonSerializer.SerializeToElement(new { weakAlgorithmCount = failing ? 2 : 0, hostKeyMinimumBits = (int?)null }),
                _ => JsonSerializer.SerializeToElement(new { matched = true, evidenceKind = "content" }),
            } }, ApiJson.Options)).ToArray();

    private static async Task<Guid> ManagedAsync(ExternalManagedFixture f, bool failing = false, Guid? scope = null, bool cancel = false)
    {
        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(1)); var run = Guid.CreateVersion7();
        await f.QueueAsync(run, scope: scope); var lease = await f.ClaimAsync(run); await f.BeginAsync(lease, run: run);
        if (cancel) await f.CloseAsync(lease, run: run);
        else
        {
            var evidence = await f.TransportEvidenceAsync(lease, typedChecks: Checks(f, failing), run: run);
            Assert.Equal("managed_runner", (await f.CompleteAsync(lease, evidence, run: run)).SourceKind);
        }
        return run;
    }

    private static async Task<(Subject Subject, Dictionary<string, Sikkerheit.Host.Data.Assessment> Rows, List<Finding> Findings)> StateAsync(ExternalManagedFixture f)
    {
        await using var db = await f.Scopes.OrganizationAsync(f.Org, Ct);
        var subject = await db.Db.Subjects.SingleAsync(row => row.OrganizationId == f.Org && row.Type == "service", Ct);
        var rows = await db.Db.Assessments.Where(row => row.OrganizationId == f.Org && row.SubjectId == subject.Id)
            .OrderByDescending(row => row.EvaluatedAt).ThenByDescending(row => row.Id).ToListAsync(Ct);
        return (subject, rows.GroupBy(row => row.CheckId).ToDictionary(g => g.Key, g => g.First()),
            await db.Db.Findings.Where(row => row.OrganizationId == f.Org && row.SubjectId == subject.Id).ToListAsync(Ct));
    }

    [Theory]
    [InlineData("testssl", "https", 8)][InlineData("ssh-audit", "ssh", 1)]
    public async Task Signed_transport_receipt_projects_only_applicable_service_controls_and_preserves_unknown_dimensions(string adapter, string service, int count)
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, adapter, adapter == "testssl" ? Tls : null, service);
        await PolicyAsync(f); await ManagedAsync(f);
        var state = await StateAsync(f);
        Assert.Equal(f.Asset.ToString("D"), state.Subject.Key); Assert.StartsWith(service + "://", state.Subject.DisplayName, StringComparison.Ordinal);
        Assert.Equal(count, state.Rows.Count);
        foreach (var (id, row) in state.Rows)
            Assert.Equal(id.StartsWith("WEB-", StringComparison.Ordinal) ? "unknown" : "pass", row.Result);
        await using var db = await f.Scopes.OrganizationAsync(f.Org, Ct);
        Assert.Empty(await db.Db.TenantConnections.ToListAsync(Ct)); Assert.Empty(await db.Db.Devices.ToListAsync(Ct));
        var coverage = await Coverage.AtAsync(db, f.Org, f.Clock.GetUtcNow(), Ct);
        Assert.Equal(count, coverage.Rows.Count); Assert.All(coverage.Rows, row => Assert.Equal("service", row.SubjectType));
        var source = await ExternalServiceInputs.ReadAsync(db, f.Asset, Ct);
        if (adapter == "testssl") Assert.Contains(source["TLS-005"].Evidence.GetProperty("limitations").EnumerateArray(), v => v.GetString() == "gost_engine_unsupported");
        else Assert.Equal(JsonValueKind.Null, source["SSH-001"].Evidence.GetProperty("facts").GetProperty("hostKeyMinimumBits").ValueKind);
    }

    [Fact]
    public async Task Managed_nuclei_matches_open_web_findings_no_answer_keeps_them_open_and_an_answer_without_match_closes_them()
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, "nuclei", Web, "http");
        await PolicyAsync(f); await ManagedAsync(f);
        var positive = await StateAsync(f);
        Assert.Equal(3, positive.Rows.Count); Assert.Equal(3, positive.Findings.Count);
        Assert.All(positive.Rows.Values, row => Assert.Equal("fail", row.Result));
        Assert.All(positive.Findings, row => Assert.Equal("open", row.TechnicalState));
        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(1)); var run = Guid.NewGuid();
        await f.QueueAsync(run); var lease = await f.ClaimAsync(run); await f.BeginAsync(lease, run: run);
        var rows = Web.Select(id => JsonSerializer.SerializeToElement(new { checkId=id,status="unsupported",reasonCode="unsupported",facts=(object?)null })).ToArray();
        var evidence = await f.TransportEvidenceAsync(lease, typedChecks: rows, run: run);
        await f.CompleteAsync(lease, evidence, run: run);
        var unknown = await StateAsync(f);
        Assert.All(unknown.Rows.Values, row => Assert.Equal("unknown", row.Result));
        Assert.Equal(3, unknown.Findings.Count); Assert.All(unknown.Findings, row => Assert.Equal("open", row.TechnicalState));
        // A fresh managed scan of the same scope: the service answered each single request and no marker matched.
        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(1)); run = Guid.NewGuid();
        await f.QueueAsync(run); lease = await f.ClaimAsync(run); await f.BeginAsync(lease, run: run);
        rows = Web.Select(id => JsonSerializer.SerializeToElement(new { checkId=id,status="observed",reasonCode=(string?)null,
            facts=new { matched=false,evidenceKind="response" } })).ToArray();
        evidence = await f.TransportEvidenceAsync(lease, typedChecks: rows, run: run);
        await f.CompleteAsync(lease, evidence, run: run);
        var closed = await StateAsync(f);
        Assert.All(closed.Rows.Values, row => Assert.Equal("pass", row.Result));
        Assert.Equal(3, closed.Findings.Count); Assert.All(closed.Findings, row => Assert.Equal("resolved", row.TechnicalState));
        await using var db = await f.Scopes.OrganizationAsync(f.Org, Ct);
        var facts = await ExternalServiceInputs.ReadAsync(db, f.Asset, Ct);
        Assert.All(facts.Values, row => Assert.Empty(row.Evidence.GetProperty("limitations").EnumerateArray()));
        Assert.All(facts.Values, row => Assert.Equal("response", row.Evidence.GetProperty("facts").GetProperty("evidenceKind").GetString()));
    }

    [Fact]
    public async Task A_different_scope_and_a_new_cancelled_attempt_never_erase_confirmed_failure_or_restore_old_pass()
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, "testssl");
        await PolicyAsync(f); await ManagedAsync(f, failing: true);
        var original = Assert.Single((await StateAsync(f)).Findings).SourceBinding;
        var scopeId = Guid.NewGuid();
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            await ExternalScopes.CreateAsync(db, new(scopeId, 1, f.Asset, 1, f.Profile, 1, f.Clock.GetUtcNow(),
                f.Clock.GetUtcNow().AddDays(1), "second-synthetic-authority", null), f.Actor, f.Clock.GetUtcNow(), Ct);
            await db.CommitAsync(Ct);
        }
        await ManagedAsync(f, scope: scopeId); await ManagedAsync(f, scope: scopeId);
        var other = await StateAsync(f);
        Assert.Equal("unknown", other.Rows["TLS-005"].Result); Assert.Equal("open", Assert.Single(other.Findings).TechnicalState);
        Assert.Equal(original, Assert.Single(other.Findings).SourceBinding);
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            var saved = await SavedFacts.ReadAsync(db, Ct); var policy = (await Policies.CurrentAsync(db, Ct))!;
            var input = saved.Input(saved.Subjects.Single(row => row.Type == "service"), "TLS-005", f.Clock.GetUtcNow());
            Assert.Equal("unknown", RuleEngine.Evaluate(input, "TLS-005", JsonDocument.Parse(policy.Configuration).RootElement).Result);
        }
        await ManagedAsync(f); Assert.Equal("resolved", Assert.Single((await StateAsync(f)).Findings).TechnicalState);
        await ManagedAsync(f, cancel: true); Assert.Equal("unknown", (await StateAsync(f)).Rows["TLS-005"].Result);
    }

    [Theory]
    [InlineData("nb", "weekly")][InlineData("nn", "weekly")][InlineData("en", "weekly")][InlineData("en", "monthly")]
    public async Task Service_finding_and_capability_limits_survive_immutable_report_roundtrip_and_later_live_changes(string language, string kind)
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, "testssl", Tls, "https");
        await PolicyAsync(f); var failed = await ManagedAsync(f, failing: true);
        var state = await StateAsync(f); Assert.Equal(2, state.Findings.Count);
        ReportSnapshot snapshot;
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            var org = await db.Db.Organizations.SingleAsync(o => o.Id == f.Org, Ct);
            var report = new Report { Id = Guid.NewGuid(), OrganizationId = f.Org, Kind = kind, Timezone = "Europe/Oslo", Language = language,
                PeriodStart = DateTimeOffset.Parse(kind == "monthly" ? "2026-09-30T22:00:00Z" : "2026-10-25T23:00:00Z"),
                PeriodEnd = DateTimeOffset.Parse(kind == "monthly" ? "2026-10-31T23:00:00Z" : "2026-11-01T23:00:00Z") };
            snapshot = await ReportBuilder.BuildAsync(db, org, report, report.PeriodEnd.AddHours(8), Ct);
            if (kind == "monthly") snapshot = snapshot with { Monthly = await MonthlyReport.BuildAsync(db, org, snapshot, null, Ct) };
        }
        var tls = Assert.Single(snapshot.ExternalEvidence!, e => e.CheckId == "TLS-005" && e.LatestAtEnd);
        Assert.Equal("fail", tls.Result); Assert.Equal(failed, tls.Source!.RunId); Assert.Equal("managed_runner", tls.Source.SourceKind);
        Assert.Contains(tls.Evidence!.Value.GetProperty("limitations").EnumerateArray(), v => v.GetString() == "gost_engine_unsupported");
        var serialized = JsonSerializer.Serialize(snapshot, ApiJson.Options); var html = ReportHtml.Render(snapshot);
        Assert.Empty(ReportHtml.MissingTranslations(snapshot));
        // The boundary of the measurement stays in the block that cannot be removed; each limitation stays in the snapshot above.
        Assert.Contains(ReportTexts.Get("paper.limits.service", language), System.Net.WebUtility.HtmlDecode(html), StringComparison.Ordinal);
        f.Clock.Freeze(snapshot.GeneratedAt); var nextScope = Guid.NewGuid();
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            await ExternalScopes.CreateAsync(db, new(nextScope, 1, f.Asset, 1, f.Profile, 1, f.Clock.GetUtcNow(),
                f.Clock.GetUtcNow().AddDays(1), "after-report-authorization", null), f.Actor, f.Clock.GetUtcNow(), Ct);
            await db.CommitAsync(Ct);
        }
        await ManagedAsync(f, scope: nextScope); await PolicyAsync(f, active: false);
        Assert.Equal(html, ReportHtml.Render(JsonSerializer.Deserialize<ReportSnapshot>(serialized, ApiJson.Options)!));
        Assert.Equal(serialized, JsonSerializer.Serialize(snapshot, ApiJson.Options));
        await using var foreign = await f.Scopes.OrganizationAsync(Guid.NewGuid(), Ct);
        Assert.Empty(await ExternalServiceInputs.ReadAsync(foreign, f.Asset, Ct));
        Assert.Empty(await Assessments.ExternalReportBasisAsync(foreign, f.Org, snapshot.PeriodStart, snapshot.PeriodEnd, language, Ct));
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_SERVICE_REPORT_OUTPUT") is { } output)
        {
            Directory.CreateDirectory(output); await File.WriteAllTextAsync(Path.Combine(output, kind + "-" + language + ".html"), html, Ct);
            await File.WriteAllTextAsync(Path.Combine(output, kind + "-" + language + ".json"), serialized, Ct);
        }
    }

    [Fact]
    public async Task Nuclei_operator_content_and_no_match_remain_unverified_with_idempotent_intake()
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, "nuclei", Web, "http"); await PolicyAsync(f);
        var now = f.Clock.GetUtcNow(); var run = Guid.CreateVersion7();
        var report = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = "sikkerheit-external-result-v1", organizationId = f.Org,
            runId = run, assetId = f.Asset, scopeRevision = 1, profileRevision = 1, adapter = "nuclei",
            toolVersion = f.Approval.ToolVersion, toolSha256 = f.Approval.ToolSha256, rulesRevision = f.Approval.RulesRevision,
            startedAt = UtcTimeConverter.Format(now), completedAt = UtcTimeConverter.Format(now), state = "completed", checks = Checks(f) }, ApiJson.Options);
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            await ExternalIntake.CreateRunAsync(db, run, f.Scope, 1, f.Actor, now, Ct);
            Assert.False((await ExternalIntake.ImportOperatorReportAsync(db, run, report, now, Ct)).Replayed); await db.CommitAsync(Ct);
        }
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        { Assert.True((await ExternalIntake.ImportOperatorReportAsync(db, run, report, now, Ct)).Replayed); await db.CommitAsync(Ct); }
        var state = await StateAsync(f); Assert.Equal(3, state.Rows.Count); Assert.Empty(state.Findings);
        Assert.All(state.Rows.Values, row => Assert.Equal("unknown", row.Result));
    }
}
