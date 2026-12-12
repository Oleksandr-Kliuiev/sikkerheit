using System.Text.Json;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.Host.Assessment;

public sealed record FindingExplanation(int PolicyVersion, DateTimeOffset ObservedAt, IReadOnlyList<AssessmentReason> Reasons);

/// <summary>Only facts available to the caller, with the policy revision and clock of the saved evaluation.</summary>
internal static class AssessmentReasons
{
    public static IReadOnlyList<AssessmentReason> Read(string check, string version, JsonElement? evidence,
        string? basis, string? parameters, DateTimeOffset evaluatedAt)
    {
        if (evidence is not { ValueKind: JsonValueKind.Object } facts) return [];
        if (basis != null && check is "WIN-007" or "WIN-008")
        {
            using var saved = JsonDocument.Parse(basis);
            if (!saved.RootElement.TryGetProperty("arguments", out var args) || args.ValueKind != JsonValueKind.Object) return [];
            if (check == "WIN-007" && args.TryGetProperty("since", out var since))
                return [new("rebootSince", check, since.GetString())];
            if (check == "WIN-008" && args.TryGetProperty("members", out var members) && members.GetString() is { } list)
                return list.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(sid => new AssessmentReason("admin", sid)).ToList();
            return [];
        }
        if (parameters is null || version != RuleEngine.RuleVersion) return [];
        using var settings = JsonDocument.Parse(parameters);
        var p = settings.RootElement;
        var reasons = new List<AssessmentReason>();
        switch (check)
        {
            case "WIN-017": SecurityExpansionRules.Defender(facts, p, reasons); break;
            case "WIN-018": SecurityExpansionRules.Login(facts, p, reasons); break;
            case "WIN-020": SecurityExpansionRules.Accounts(facts, p, reasons); break;
            case "SYS-005":
            case "SYS-006":
                foreach (var job in BackupChecks.Evaluate(check, facts, p, evaluatedAt).Values)
                    reasons.AddRange(job.Reasons);
                break;
        }
        return reasons;
    }

    // Use the assessment at the end of the report, never a later collection or the customer's current policy.
    public static async Task<Dictionary<Guid, FindingExplanation>> AtAsync(DbScope db, Guid org,
        IReadOnlyList<OpenFinding> open, DateTimeOffset end, CancellationToken ct)
    {
        var ids = open.Where(f => f.CheckId is "WIN-007" or "WIN-008" or "WIN-017" or "WIN-018" or "WIN-020")
            .Select(f => f.FindingId).ToArray();
        var result = new Dictionary<Guid, FindingExplanation>();
        if (ids.Length == 0) return result;
        await using var command = new NpgsqlCommand("""
            select f.id, f.check_id, a.rule_version, a.evaluated_policy_version, a.evaluated_at,
                   a.observed_at, a.basis_snapshot::text, o.evidence::text
            from finding f
            join lateral (
                select * from assessment p
                where p.organization_id=f.organization_id and p.subject_id=f.subject_id and p.check_id=f.check_id
                  and p.assessment_scope='current' and p.evaluated_at < @end
                order by p.evaluated_at desc, p.id desc limit 1
            ) a on a.result='fail' and a.evidence_availability <> 'expired'
            join observation o on o.organization_id=f.organization_id and o.id=a.observation_id
            where f.organization_id=@org and f.id=any(@ids) and o.evidence is not null
            """, db.Connection, db.Transaction);
        command.Parameters.AddWithValue("ids", ids);
        command.Parameters.AddWithValue("org", org);
        command.Parameters.AddWithValue("end", end);
        var rows = new List<(Guid Id, string Check, string Rule, int Version, DateTimeOffset Evaluated,
            DateTimeOffset Observed, string Basis, string Evidence)>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
                rows.Add((reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetInt32(3),
                    reader.GetFieldValue<DateTimeOffset>(4), reader.GetFieldValue<DateTimeOffset>(5), reader.GetString(6), reader.GetString(7)));
        }
        var parameters = await Policies.ParametersAsync(db, rows.Select(r => (r.Version, r.Check)), ct);
        foreach (var r in rows)
        {
            using var facts = JsonDocument.Parse(r.Evidence);
            var reasons = Read(r.Check, r.Rule, facts.RootElement, r.Basis, parameters.GetValueOrDefault((r.Version, r.Check)), r.Evaluated);
            if (reasons.Count != 0) result.Add(r.Id, new FindingExplanation(r.Version, r.Observed, reasons));
        }
        return result;
    }
}
