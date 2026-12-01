using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.Host.Assessment;

public sealed record SavedOutcome(Guid SubjectId, string CheckId, string? Result, string? ReasonCode);

/// <summary>A bounded, consistent read of current projections. Historical/late batches cannot supply current facts.</summary>
public sealed record SavedFacts(IReadOnlyList<Subject> Subjects, IReadOnlyList<Device> Devices,
    IReadOnlyDictionary<(Guid, string), Observation> Inputs, IReadOnlyList<SavedOutcome>? Outcomes = null,
    IReadOnlyDictionary<Guid, Observation>? ServerInventory = null,
    IReadOnlyDictionary<(Guid, string), string>? SourceBindings = null)
{
    public IReadOnlyDictionary<string, string>? ServiceKinds { get; init; }

    /// <summary>The Entra tenant of the active Microsoft 365 connection, expected by WIN-010 when the policy names none.</summary>
    public Guid? ConnectedTenantId { get; init; }
    public const int MaxSubjects = 5000;
    public const int MaxPairs = 100000;
    private readonly Dictionary<Guid, Device> _devices = Devices.ToDictionary(d => d.Id);

    public static async Task<SavedFacts> ReadAsync(DbScope scope, CancellationToken ct)
    {
        var org = scope.OrganizationId!.Value;
        var subjects = await scope.Db.Subjects.AsNoTracking().Where(s => s.OrganizationId == org && s.RetiredAt == null)
            .OrderBy(s => s.Id).Take(MaxSubjects + 1).ToListAsync(ct);
        var devices = await CollectionSnapshots.ActiveDevicesAsync(scope, MaxSubjects + 1, ct);
        var batches = await CollectionSnapshots.ProjectionBatchesAsync(scope, ct);
        var runs = await CollectionRuns.ProjectionRunsAsync(scope, ct, 10001);
        if (runs.Count > 10000) TooLarge();
        var runIds = runs.Select(r => r.Id).ToArray();
        var completed = runs.Select(r => r.CompletedAt!.Value).ToArray();
        if (subjects.Count > MaxSubjects || devices.Count > MaxSubjects) TooLarge();
        // Agent inputs come strictly from the projection batch, including checks that were inactive when received.
        // Other sources use the current assessment's exact observation pointer; expired evidence stays missing.
        var query = scope.Db.Observations.FromSqlInterpolated($"""
            with runs as (select * from unnest({runIds}, {completed}) as r(id,completed_at)),
            graph as (
              select distinct on (o.subject_id,o.check_id) o.id from observation o join runs r on r.id=o.collection_run_id
              where o.organization_id={org} and o.source='graph'
              order by o.subject_id,o.check_id,r.completed_at desc,o.id desc),
            latest as (
              select distinct on (subject_id,check_id) observation_id from assessment
              where organization_id={org} and assessment_scope='current' and check_id not like 'WIN-%' and check_id not like 'MAC-%' and check_id not like 'LIN-%'
              order by subject_id,check_id,evaluated_at desc,id desc)
            select o.* from observation o join subject s on s.organization_id=o.organization_id and s.id=o.subject_id
            where o.organization_id={org} and s.retired_at is null and (
              (o.source='agent' and o.scan_batch_id=any({batches}))
              or (o.source='graph' and o.id in (select id from graph))
              or (o.source='server' and o.id in (select observation_id from latest)))
            order by o.id limit {MaxPairs + 1}
            """).AsNoTracking();
        var observations = new List<Observation>(); long characters = 0;
        await foreach (var row in query.AsAsyncEnumerable().WithCancellation(ct))
        {
            characters += row.Evidence?.Length ?? 0;
            if (characters > 16 * 1024 * 1024 || observations.Count >= MaxPairs) TooLarge();
            observations.Add(row);
        }
        var activeDevices = devices.Select(d => d.Id).ToHashSet();
        subjects = subjects.Where(s => s.DeviceId is null || activeDevices.Contains(s.DeviceId.Value)).ToList();
        var ids = subjects.Select(s => s.Id).ToHashSet();
        var outcomes = await scope.Db.Database.SqlQuery<SavedOutcome>($"""
            select distinct on (subject_id,check_id) subject_id as "SubjectId", check_id as "CheckId",
                result as "Result", reason_code as "ReasonCode" from assessment
            where organization_id={org} and assessment_scope='current'
            order by subject_id,check_id,evaluated_at desc,id desc limit {MaxPairs + 1}
            """).ToListAsync(ct);
        if (outcomes.Count > MaxPairs) TooLarge();
        var bindings = await scope.Db.Findings.AsNoTracking().Where(f => f.OrganizationId == org && f.TechnicalState == "open"
            && (f.CheckId.StartsWith("DNS-") || f.CheckId.StartsWith("TLS-") || f.CheckId.StartsWith("SSH-") || f.CheckId.StartsWith("WEB-"))).Select(f => new { f.SubjectId, f.CheckId, f.SourceBinding }).Take(MaxPairs + 1).ToListAsync(ct);
        if (bindings.Count > MaxPairs) TooLarge();
        return new(subjects, devices, observations.Where(o => ids.Contains(o.SubjectId))
            .ToDictionary(o => (o.SubjectId, o.CheckId)), outcomes.Where(o => ids.Contains(o.SubjectId)).ToList(), null,
            bindings.ToDictionary(row => (row.SubjectId, row.CheckId), row => row.SourceBinding ?? ""))
        { ServiceKinds = await ExternalServiceInputs.KindsAsync(scope, ct, subjects.Where(s => s.Type == "service").Select(s => s.Key).ToArray()),
          ConnectedTenantId = await WindowsEvaluator.ConnectedTenantAsync(scope, org, ct) };
    }

    private static void TooLarge() => throw new ApiProblemException(ProblemCodes.SchemaViolation, "Preview exceeds bounded organization size");

    public RuleInput? Input(Subject subject, string checkId, DateTimeOffset now) =>
        Inputs.TryGetValue((subject.Id, checkId), out var row)
            ? WindowsEvaluator.ToInput(row, subject) with { EvaluatedAt = now,
                RequiredSourceBinding = SourceBindings?.GetValueOrDefault((subject.Id, checkId)) } : null;

    public bool Applies(Subject subject, CheckDefinition check)
    {
        if (subject.Type != check.SubjectType) return false;
        if (subject.Type == "service" && !ServiceControls.Applies(check.CheckId, ServiceKinds?.GetValueOrDefault(subject.Key))) return false;
        // M365-002 has subjects only where the collector reported a privileged-role observation.
        // Match M365Evaluator.RecalculateAsync and Coverage; missing methods on a known admin still have an input.
        if (check.CheckId == "M365-002" && !Inputs.ContainsKey((subject.Id, check.CheckId))) return false;
        if (subject.DeviceId is not { } id) return true;
        var platform = _devices[id].Platform;
        return check.CheckId.StartsWith("WIN-", StringComparison.Ordinal) ? platform == "windows"
            : check.CheckId.StartsWith("MAC-", StringComparison.Ordinal) ? platform == "macos"
            : check.CheckId.StartsWith("LIN-", StringComparison.Ordinal) ? platform == "linux"
            : platform == "windows" || check.CheckId == "SYS-001";
    }

    public bool Stale(Subject subject, string id, JsonElement configuration, DateTimeOffset now) =>
        !Inputs.TryGetValue((subject.Id, id), out var row) || row.ObservedAt > now ||
        now - row.ObservedAt > TimeSpan.FromHours(configuration.GetProperty("checks").GetProperty(id)
            .GetProperty("freshnessWindowHours").GetInt32());
}
