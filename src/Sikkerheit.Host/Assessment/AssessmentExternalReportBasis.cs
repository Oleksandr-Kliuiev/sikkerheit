using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

public sealed record AssessmentExternalReportBasis(Guid Id, string CheckId, FindingSubject Subject, string Mode,
    string? Result, string? Severity, string? ReasonCode, int SourcePolicyVersion, int EvaluatedPolicyVersion,
    string RuleVersion, DateTimeOffset ObservedAt, DateTimeOffset EvaluatedAt, string Explanation,
    string EvidenceAvailability, string? Evidence, string? SourceBinding, bool LatestAtEnd, bool LastConfirmedFail);

public static partial class Assessments
{
    /// <summary>End-of-period basis, last confirmed risks and event-linked assessments; never re-evaluates facts.</summary>
    public static async Task<IReadOnlyList<AssessmentExternalReportBasis>> ExternalReportBasisAsync(DbScope scope,
        Guid org, DateTimeOffset start, DateTimeOffset end, string language, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            with eligible as (
                select * from assessment where organization_id=@org and assessment_scope='current'
                    and (check_id like 'DNS-%' or check_id like 'TLS-%' or check_id like 'SSH-%' or check_id like 'WEB-%') and evaluated_at<=@end),
            latest as (select distinct on (subject_id,check_id) id from eligible
                order by subject_id,check_id,evaluated_at desc,id desc),
            risks as (select distinct on (subject_id,check_id) id from eligible where result='fail'
                order by subject_id,check_id,evaluated_at desc,id desc)
            select a.id,a.check_id,s.type,s.key,s.display_name,a.assessment_mode,a.result,a.severity,a.reason_code,
                a.source_policy_version,a.evaluated_policy_version,a.rule_version,a.observed_at,a.evaluated_at,
                a.basis_snapshot::text,a.evidence_availability,o.evidence::text,a.source_binding,
                a.id in (select id from latest),a.id in (select id from risks)
            from eligible a join subject s on s.organization_id=@org and s.id=a.subject_id
            left join observation o on o.organization_id=@org and o.id=a.observation_id
                and o.subject_id=a.subject_id and o.check_id=a.check_id and o.collection_status='collected'
            where a.id in (select id from latest) or a.id in (select id from risks)
                or exists (select 1 from finding_event e where e.organization_id=@org and e.assessment_id=a.id
                    and e.occurred_at>=@start and e.occurred_at<@end)
            order by a.check_id,s.key,a.evaluated_at,a.id limit 20001
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org); command.Parameters.AddWithValue("start", start);
        command.Parameters.AddWithValue("end", end);
        var rows = new List<AssessmentExternalReportBasis>();
        await using var r = await command.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            var mode = r.GetString(5); var basis = r.GetString(14);
            rows.Add(new(r.GetGuid(0), r.GetString(1), new(r.GetString(2), r.GetString(3), Text(4)), mode,
                Text(6), Text(7), Text(8), r.GetInt32(9), r.GetInt32(10), r.GetString(11),
                r.GetFieldValue<DateTimeOffset>(12), r.GetFieldValue<DateTimeOffset>(13),
                mode == "informational" ? Texts.InformationalExplanation(basis, language) : Texts.Explanation(basis, language),
                r.GetString(15), Text(16), Text(17), r.GetBoolean(18), r.GetBoolean(19)));
        }
        if (rows.Count > 20000) throw new InvalidOperationException("External report basis exceeds its bounded capacity");
        return rows.AsReadOnly();
        string? Text(int index) => r.IsDBNull(index) ? null : r.GetString(index);
    }
}
