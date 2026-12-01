using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalDomainAssessmentTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Domain_is_assessed_without_m365_and_missing_checks_remain_unknown()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        var missing = await f.StateAsync(); Assert.Equal(5, missing.Assessments.Count);
        Assert.All(missing.Assessments.Values, row => Assert.Equal("unknown", row.Result));
        await f.RunAsync(); var state = await f.StateAsync();
        Assert.Equal(f.Api.Asset.ToString("D"), state.Subject.Key); Assert.Equal("example.test", state.Subject.DisplayName);
        Assert.Equal("pass", state.Assessments["DNS-001"].Result); Assert.Equal("pass", state.Assessments["DNS-002"].Result);
        Assert.All(new[] { "DNS-003", "DNS-004", "DNS-005" }, id => Assert.Equal("unknown", state.Assessments[id].Result));
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Admin.GetAsync(f.Api.OrganizationPath +
            $"/assessments?subjectType=domain&subjectKey={f.Api.Asset:D}&checkId=DNS-001", "AssessmentPage")).Status);
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        Assert.All(await db.Db.TenantConnections.ToListAsync(Ct), connection => Assert.Equal("not_connected", connection.Status));
        var coverage = await Coverage.AtAsync(db, f.Api.Org, f.Now, Ct);
        var domainRows = coverage.Rows.Where(row => row.CheckId.StartsWith("DNS-", StringComparison.Ordinal)).ToArray();
        Assert.Equal(5, domainRows.Length); Assert.Equal(2, domainRows.Count(row => row.Result == "pass"));
        Assert.Equal(3, domainRows.Count(row => row.Result == "unknown"));
        var inputs = await ExternalDomainInputs.ReadAsync(db, f.Api.Asset, Ct);
        Assert.Equal("not_checked", inputs["spf"].Evidence.GetProperty("dkimStatus").GetString());
    }

    [Fact]
    public async Task Pending_and_late_old_operator_import_do_not_replace_a_newer_terminal_managed_attempt()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        await f.RunAsync(); var before = await f.StateAsync();
        f.Advance();
        var report = f.Api.Report(); report["toolVersion"] = "6.0.4";
        Assert.Equal(HttpStatusCode.OK, (await f.Api.ImportAsync(report)).Status);
        var after = await f.StateAsync();
        Assert.Equal(before.Assessments["DNS-001"].Id, after.Assessments["DNS-001"].Id);
        Assert.Equal(before.Observations, after.Observations);
        var pending = await f.QueueAsync();
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var inputs = await ExternalDomainInputs.ReadAsync(db, f.Api.Asset, Ct);
        Assert.NotEqual(pending, inputs["spf"].RunId);
    }

    [Fact]
    public async Task Confirmed_fail_and_complete_same_control_fix_work_inside_partial_runs()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(incomplete: true); f.Runner.DmarcUnavailable = true; await f.RunAsync();
        var failed = await f.StateAsync(); Assert.Equal("fail", failed.Assessments["DNS-001"].Result);
        Assert.Equal("unknown", failed.Assessments["DNS-002"].Result);
        var finding = Assert.Single(failed.Findings); Assert.Equal("open", finding.TechnicalState);
        f.Runner.SpfFacts = null; await f.RunAsync();
        var fixedState = await f.StateAsync(); Assert.Equal("pass", fixedState.Assessments["DNS-001"].Result);
        Assert.Equal("resolved", Assert.Single(fixedState.Findings).TechnicalState);
        Assert.Equal("unknown", fixedState.Assessments["DNS-002"].Result);
    }

    [Fact]
    public async Task Repeated_pass_in_a_different_scope_does_not_erase_the_confirmed_failure_context_or_preview()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(); await f.RunAsync(); var original = Assert.Single((await f.StateAsync()).Findings).SourceBinding;
        var scope = await f.NewScopeAsync(); f.Runner.SpfFacts = null;
        await f.RunAsync(scope); await f.RunAsync(scope);
        var state = await f.StateAsync(); Assert.Equal("unknown", state.Assessments["DNS-001"].Result);
        var finding = Assert.Single(state.Findings); Assert.Equal("open", finding.TechnicalState); Assert.Equal(original, finding.SourceBinding);
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            var facts = await SavedFacts.ReadAsync(db, Ct); var policy = (await Policies.CurrentAsync(db, Ct))!;
            using var config = JsonDocument.Parse(policy.Configuration);
            var input = facts.Input(facts.Subjects.Single(s => s.Type == "domain"), "DNS-001", f.Now);
            Assert.Equal("unknown", RuleEngine.Evaluate(input, "DNS-001", config.RootElement).Result);
        }
        f.BroadSpf(); await f.RunAsync(scope); f.Runner.SpfFacts = null; await f.RunAsync(scope);
        Assert.Equal("resolved", Assert.Single((await f.StateAsync()).Findings).TechnicalState);
    }

    [Theory]
    [InlineData("cancel")][InlineData("failure")]
    public async Task A_new_terminal_attempt_without_evidence_replaces_old_pass_with_unknown(string fault)
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        await f.RunAsync(); Assert.Equal("pass", (await f.StateAsync()).Assessments["DNS-001"].Result);
        var id = await f.QueueAsync();
        if (fault == "cancel")
            Assert.Equal(HttpStatusCode.OK, (await f.Api.Technician.SendAsync(HttpMethod.Post, f.Api.Path + $"/runs/{id}/cancel", null, "ExternalExecution")).Status);
        else f.Runner.SpfFacts = JsonSerializer.SerializeToElement(new { unexpected = true });
        await f.DrainAsync(); var state = await f.StateAsync();
        Assert.Equal("unknown", state.Assessments["DNS-001"].Result); Assert.NotNull(state.Assessments["DNS-001"].ObservationId);
    }

    [Fact]
    public async Task Freshness_and_policy_jobs_refresh_domain_assessments_and_preserve_findings()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(); await f.RunAsync(); f.Advance(TimeSpan.FromHours(72));
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        { await JobQueue.EnqueueAsync(db, "freshness_sweep", f.Api.Org, "domain-freshness", null, f.Now, Ct); await db.CommitAsync(Ct); }
        await f.DrainAsync(); var stale = await f.StateAsync();
        Assert.Equal("unknown", stale.Assessments["DNS-001"].Result); Assert.Equal("unknown", Assert.Single(stale.Findings).Quality);
        await f.PolicyAsync(active: false); await f.DrainAsync();
        Assert.Equal("resolved", Assert.Single((await f.StateAsync()).Findings).TechnicalState);
        await using var read = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var coverage = await Coverage.AtAsync(read, f.Api.Org, f.Now, Ct);
        Assert.DoesNotContain(coverage.Rows, row => row.CheckId.StartsWith("DNS-", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Retirement_preserves_subject_history_and_marks_the_finding_subject_retired()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        f.BroadSpf(); await f.RunAsync();
        Assert.Equal(HttpStatusCode.OK, (await f.Api.Admin.SendAsync(HttpMethod.Post, f.Api.Path + $"/assets/{f.Api.Asset}/retire", null,
            "ExternalAsset", ifMatch: "\"1\"")).Status);
        var state = await f.StateAsync(); Assert.NotNull(state.Subject.RetiredAt); Assert.Equal("resolved", Assert.Single(state.Findings).TechnicalState);
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        Assert.Contains(await db.Db.FindingEvents.Where(e => e.OrganizationId == f.Api.Org).ToListAsync(Ct), e => e.EventType == "subject_retired");
        Assert.DoesNotContain(await db.Db.FindingEvents.Where(e => e.OrganizationId == f.Api.Org).ToListAsync(Ct), e => e.EventType == "resolved");
    }

    [Fact]
    public async Task Operator_only_latest_attempt_retains_provenance_and_unknown_instead_of_creating_a_security_finding()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres);
        var report = f.Api.Report(); report["toolVersion"] = "6.0.4";
        Assert.Equal(HttpStatusCode.OK, (await f.Api.ImportAsync(report)).Status);
        var state = await f.StateAsync(); Assert.Empty(state.Findings);
        Assert.Equal("unknown", state.Assessments["DNS-001"].Result);
        await using var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        var inputs = await ExternalDomainInputs.ReadAsync(db, f.Api.Asset, Ct);
        Assert.Equal("operator_provided", inputs["spf"].Evidence.GetProperty("sourceKind").GetString());
    }

    [Fact]
    public async Task Newer_single_check_profile_does_not_mask_an_unrelated_control_and_is_hidden_from_other_orgs()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); await f.RunAsync(); f.Advance();
        var profile = Guid.NewGuid(); var authorization = Guid.NewGuid(); var run = Guid.NewGuid();
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            await ExternalProfiles.CreateAsync(db, new(profile, 1, "checkdmarc", "6.0.4", new string('a', 64),
                "sha256:" + new string('b', 64), ["spf"]), f.Api.Admin.EntraUserId, f.Now, Ct);
            await ExternalScopes.CreateAsync(db, new(authorization, 1, f.Api.Asset, 1, profile, 1,
                f.Now, f.Now.AddDays(1), "single-check-synthetic", null), f.Api.Admin.EntraUserId, f.Now, Ct);
            await ExternalIntake.CreateRunAsync(db, run, authorization, 1, f.Api.Admin.EntraUserId, f.Now, Ct);
            var report = f.Api.Report(); report["runId"] = run; report["toolVersion"] = "6.0.4";
            report["checks"]!.AsArray().RemoveAt(1);
            await ExternalIntake.ImportOperatorReportAsync(db, run, System.Text.Encoding.UTF8.GetBytes(report.ToJsonString()), f.Now, Ct);
            await db.CommitAsync(Ct);
        }
        var state = await f.StateAsync(); Assert.Equal("unknown", state.Assessments["DNS-001"].Result);
        Assert.Equal("pass", state.Assessments["DNS-002"].Result);
        await using var foreign = await f.Scopes.OrganizationAsync(Guid.NewGuid(), Ct);
        Assert.Empty(await ExternalDomainInputs.ReadAsync(foreign, f.Api.Asset, Ct));
        Assert.Empty(await foreign.Db.Subjects.ToListAsync(Ct));
    }

    [Fact]
    public async Task Rule_upgrade_reuses_source_facts_and_marks_resolution_as_rule_change()
    {
        await using var f = await ExternalDomainFixture.CreateAsync(postgres); await f.RunAsync();
        var before = await f.StateAsync(); var current = before.Assessments["DNS-001"];
        await using (var db = await f.Scopes.OrganizationAsync(f.Api.Org, Ct))
        {
            var old = await db.Db.Assessments.SingleAsync(a => a.OrganizationId == f.Api.Org && a.Id == current.Id, Ct);
            old.RuleVersion = "1.0.4"; old.Result = "fail"; old.Severity = "warning";
            old.BasisSnapshot = M365Evaluator.Snapshot("DNS-001", "assessed", old.EvaluatedPolicyVersion,
                RuleOutcome.Fail("warning", "domain.spf_broad"), old.ObservedAt);
            db.Db.Findings.Add(new() { OrganizationId = f.Api.Org, Id = Guid.NewGuid(), SubjectId = before.Subject.Id,
                CheckId = "DNS-001", SourceBinding = old.SourceBinding, LatestAssessmentId = old.Id,
                LatestObservedAt = old.ObservedAt, OpenedAt = f.Now });
            await db.Db.SaveChangesAsync(Ct);
            await JobQueue.EnqueueAsync(db, "recalculate_policy", f.Api.Org, "rule:" + RuleEngine.RuleVersion, null, f.Now, Ct);
            await db.CommitAsync(Ct);
        }
        await f.DrainAsync(); var after = await f.StateAsync();
        Assert.Equal("pass", after.Assessments["DNS-001"].Result);
        Assert.Equal(current.ObservationId, after.Assessments["DNS-001"].ObservationId);
        Assert.Equal(before.Observations, after.Observations);
        await using var read = await f.Scopes.OrganizationAsync(f.Api.Org, Ct);
        Assert.Contains(await read.Db.FindingEvents.Where(e => e.OrganizationId == f.Api.Org).ToListAsync(Ct),
            e => e.EventType == "resolved" && e.Cause == "rule_change");
    }
}
