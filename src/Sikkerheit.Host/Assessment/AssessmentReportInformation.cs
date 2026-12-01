using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Agents;

namespace Sikkerheit.Host.Assessment;

public sealed record AssessmentInformation(string CheckId, FindingSubject Subject, DateTimeOffset ObservedAt, string Explanation,
    string? Evidence = null);

public static partial class Assessments
{
    /// <summary>Latest current facts at period end, preserving source limitations while avoiding discarded pass/fail claims.</summary>
    public static async Task<IReadOnlyList<AssessmentInformation>> ReportInformationAsync(DbScope scope, Guid org,
        DateTimeOffset end, string language, CancellationToken ct)
    {
        var names = await CollectionSnapshots.NamesAsync(scope, ct);
        await using var command = new NpgsqlCommand("""
            with latest as (
                select distinct on (subject_id, check_id) subject_id, check_id, assessment_mode, observed_at, basis_snapshot, observation_id
                from assessment
                where organization_id=@org and assessment_scope='current' and evaluated_at<=@end
                order by subject_id, check_id, evaluated_at desc, id desc)
            select a.check_id,s.type,s.key,s.display_name,
                a.observed_at,a.basis_snapshot::text,o.evidence::text,s.device_id
            from latest a join subject s on s.organization_id=@org and s.id=a.subject_id
            left join observation o on o.organization_id=@org and o.id=a.observation_id
                and o.subject_id=a.subject_id and o.check_id=a.check_id and o.collection_status='collected'
            where a.assessment_mode='informational'
                and (a.check_id like 'M365-%' or a.check_id like 'WIN-%' or a.check_id like 'MAC-%' or a.check_id like 'LIN-%' or a.check_id like 'SYS-%' or a.check_id like 'DNS-%' or a.check_id like 'TLS-%' or a.check_id like 'SSH-%' or a.check_id like 'WEB-%')
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", org); command.Parameters.AddWithValue("end", end);
        var rows = new List<AssessmentInformation>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var name = reader.IsDBNull(3) ? null : reader.GetString(3);
            var deviceName = reader.IsDBNull(7) ? null : names.GetValueOrDefault(reader.GetGuid(7));
            name = reader.GetString(1) == "volume" ? string.Join(" — ", new[] { deviceName, name }.Where(n => n is not null)) : name ?? deviceName;
            rows.Add(new AssessmentInformation(reader.GetString(0),
                new FindingSubject(reader.GetString(1), reader.GetString(2), name),
                reader.GetFieldValue<DateTimeOffset>(4), Texts.InformationalExplanation(reader.GetString(5), language),
                reader.IsDBNull(6) ? null : reader.GetString(6)));
        }
        return rows;
    }
}
