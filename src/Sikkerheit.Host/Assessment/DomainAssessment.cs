using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

/// <summary>Assessment's domain projection, serialized with intake and retirement by the organization row.</summary>
public static class DomainAssessment
{
    public static readonly IReadOnlyDictionary<string, string> SourceChecks = new Dictionary<string, string>(StringComparer.Ordinal)
    { ["DNS-001"] = "spf", ["DNS-002"] = "dmarc", ["DNS-003"] = "mta_sts", ["DNS-004"] = "tls_reporting", ["DNS-005"] = "dnssec" };
    private static readonly ContractSchemas Schemas = new();

    public static async Task RefreshAsync(DbScope scope, Guid assetId, DateTimeOffset now, string cause, CancellationToken ct,
        Guid? actor = null)
    {
        await OrganizationLifecycle.LockAsync(scope, ct);
        var asset = await ExternalAssets.FindAsync(scope, assetId, ct, forUpdate: true);
        if (asset?.Target.Kind == "service")
        {
            await ServiceAssessment.RefreshAsync(scope, asset, now, cause, ct, actor);
            return;
        }
        if (asset?.Target.Kind != "domain") return;
        var org = scope.OrganizationId!.Value; var key = assetId.ToString("D");
        var subject = await scope.Db.Subjects.SingleOrDefaultAsync(s => s.OrganizationId == org && s.Type == "domain" && s.Key == key, ct);
        if (subject is null)
        {
            subject = new Subject { OrganizationId = org, Id = Guid.CreateVersion7(), Type = "domain", Key = key,
                DisplayName = asset.Target.Host, FirstSeenAt = asset.CreatedAt, LastSeenAt = asset.CreatedAt };
            scope.Db.Subjects.Add(subject);
        }
        var findings = await scope.Db.Findings.Where(f => f.OrganizationId == org && f.SubjectId == subject.Id).ToListAsync(ct);
        var machine = new FindingMachine(scope.Db, org, now);
        if (asset.Status == "retired")
        {
            subject.RetiredAt = asset.UpdatedAt;
            foreach (var finding in findings) machine.Retire(finding, actor is null ? "source_change" : "manual_action", actor);
            await scope.Db.SaveChangesAsync(ct);
            return;
        }
        subject.RetiredAt = null;
        var policy = await Policies.CurrentAsync(scope, ct);
        if (policy is null) { await scope.Db.SaveChangesAsync(ct); return; }
        using var document = JsonDocument.Parse(policy.Configuration);
        var config = document.RootElement;
        var inputs = await ExternalDomainInputs.ReadAsync(scope, assetId, ct);
        var previous = await scope.Db.Assessments.FromSqlInterpolated($"""
            select distinct on (check_id) * from assessment
            where organization_id={org} and subject_id={subject.Id} and assessment_scope='current'
            order by check_id,evaluated_at desc,id desc
            """).ToDictionaryAsync(row => row.CheckId, ct);
        var observationIds = previous.Values.Where(row => row.ObservationId is not null).Select(row => row.ObservationId!.Value).ToArray();
        var observations = await scope.Db.Observations.Where(o => o.OrganizationId == org && observationIds.Contains(o.Id))
            .ToDictionaryAsync(row => row.Id, ct);
        var assessor = new Assessor(scope, policy, config, "current", cause, now, findings);
        foreach (var (id, sourceCheck) in SourceChecks)
        {
            var finding = findings.FirstOrDefault(row => row.CheckId == id);
            if (!PolicyImpact.Active(config, id))
            {
                if (finding is not null) machine.PolicyRemoved(finding);
                continue;
            }
            var source = inputs.GetValueOrDefault(sourceCheck);
            if (source is not null && Schemas.ValidateComponent(id.Replace("-", "", StringComparison.Ordinal) + "Evidence", source.Evidence).Count != 0)
                throw new InvalidOperationException("Domain projection violates the evidence contract");
            var input = source is null ? null : new RuleInput(id, subject.Key, "collected", source.Evidence, null, source.ObservedAt)
            { EvaluatedAt = now, RequiredSourceBinding = finding is { TechnicalState: "open" } ? finding.SourceBinding ?? "" : null };
            var outcome = RuleEngine.Evaluate(input, id, config);
            var prior = previous.GetValueOrDefault(id);
            var oldObservation = prior?.ObservationId is { } observationId ? observations.GetValueOrDefault(observationId) : null;
            var observation = source is null ? null : oldObservation is not null && oldObservation.Evidence is { } stored &&
                SameEvidence(stored, source.Evidence) ? oldObservation : new Observation
                {
                    OrganizationId = org, Id = Guid.CreateVersion7(), SubjectId = subject.Id, CheckId = id, Source = "server",
                    ObservedAt = source.ObservedAt, ReceivedAt = source.ReceivedAt, CollectionStatus = "collected", Evidence = source.Evidence.GetRawText(),
                };
            if (prior is not null && prior.ObservationId == observation?.Id && prior.EvaluatedPolicyVersion == policy.Version &&
                prior.RuleVersion == RuleEngine.RuleVersion && prior.Result == outcome.Result && prior.Severity == outcome.Severity &&
                prior.ReasonCode == outcome.ReasonCode && prior.SourceBinding == source?.SourceBinding &&
                (source is null || SameExplanation(prior.BasisSnapshot, outcome.Explanation))) continue;
            if (observation is not null && observation != oldObservation) scope.Db.Observations.Add(observation);
            assessor.Cause = cause == "policy_change" && prior is not null && prior.EvaluatedPolicyVersion == policy.Version
                && prior.RuleVersion != RuleEngine.RuleVersion ? "rule_change" : cause;
            assessor.Add(subject, id, outcome, observation, source?.ObservedAt ?? now, source?.ReceivedAt ?? now,
                observation == oldObservation && prior is not null ? prior.SourcePolicyVersion : policy.Version, source?.SourceBinding);
        }
        if (inputs.Count > 0) subject.LastSeenAt = inputs.Values.Max(row => row.ObservedAt);
        await scope.Db.SaveChangesAsync(ct);
    }

    private static bool SameExplanation(string snapshot, string explanation)
    {
        using var document = JsonDocument.Parse(snapshot);
        return document.RootElement.GetProperty("explanation").GetString() == explanation;
    }

    private static bool SameEvidence(string stored, JsonElement evidence)
    {
        using var document = JsonDocument.Parse(stored);
        return JsonElement.DeepEquals(document.RootElement, evidence);
    }
}
