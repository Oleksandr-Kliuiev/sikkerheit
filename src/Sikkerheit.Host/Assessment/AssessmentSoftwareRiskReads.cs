using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

public sealed record SoftwareRiskAssessment(Guid Id, string SubjectType, string SubjectKey, string? DisplayName,
    Guid? DeviceId, DateTimeOffset ObservedAt, string BasisSnapshot, string Result, string? Severity,
    int SourcePolicyVersion, int EvaluatedPolicyVersion, string RuleVersion);

public static partial class Assessments
{
    /// <summary>Saved current WIN-016 basis at the report boundary; never reads a live advisory feed.</summary>
    public static async Task<IReadOnlyList<SoftwareRiskAssessment>> SoftwareRisksAtAsync(DbScope scope, Guid organizationId,
        DateTimeOffset at, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            with latest as (
                select distinct on (subject_id) id, subject_id, assessment_mode, observed_at, basis_snapshot, result, severity,
                    source_policy_version, evaluated_policy_version, rule_version
                from assessment
                where organization_id=@org and check_id='WIN-016' and assessment_scope='current' and evaluated_at<=@end
                order by subject_id, evaluated_at desc, id desc)
            select a.id,s.type,s.key,s.display_name,a.observed_at,a.basis_snapshot::text,a.result,a.severity,s.device_id,
                a.source_policy_version,a.evaluated_policy_version,a.rule_version
            from latest a join subject s on s.organization_id=@org and s.id=a.subject_id
            where a.assessment_mode='assessed'
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId); command.Parameters.AddWithValue("end", at);
        var rows = new List<SoftwareRiskAssessment>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            rows.Add(new(reader.GetGuid(0), reader.GetString(1), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3), reader.IsDBNull(8) ? null : reader.GetGuid(8),
                reader.GetFieldValue<DateTimeOffset>(4), reader.GetString(5), reader.IsDBNull(6) ? "unknown" : reader.GetString(6),
                reader.IsDBNull(7) ? null : reader.GetString(7), reader.GetInt32(9), reader.GetInt32(10), reader.GetString(11)));
        return rows;
    }
}
