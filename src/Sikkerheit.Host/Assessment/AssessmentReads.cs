using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Assessment;

/// <summary>The subject of a finding as reports name it.</summary>
public sealed record FindingSubject(string Type, string Key, string? Name);

/// <summary>An event that changed the technical state of a finding, with the severity of the finding at that moment.</summary>
public sealed record FindingStateEvent(Guid FindingId, string CheckId, FindingSubject Subject, string EventType, string Cause,
    string Severity, DateTimeOffset OccurredAt, Guid? AssessmentId = null);

/// <summary>A finding open at a moment: its severity and workflow state then, and when it was opened last.</summary>
public sealed record OpenFinding(Guid FindingId, string CheckId, FindingSubject Subject, string Severity, string WorkflowState,
    DateTimeOffset OpenedAt, DateTimeOffset? LastFailureAt = null);

/// <summary>The last risk decision of a finding before a moment.</summary>
public sealed record LatestDecision(Guid FindingId, string CheckId, FindingSubject Subject, string Decision, string? Reason,
    DateTimeOffset? ReviewAt, Guid DecidedBy, DateTimeOffset DecidedAt);

/// <summary>Critical findings of an organization and a check opened or reopened by the source.</summary>

/// <summary>Open findings of an organization by severity.</summary>
public sealed record OpenCounts(int Critical, int Warning);

public sealed record VerifiedFindingEvent(Guid Id, Guid OrganizationId, Guid FindingId, string CheckId, string Subject, DateTimeOffset OccurredAt);

/// <summary>One week [Start, End) of an organization, named by its ISO week key.</summary>
public sealed record OrganizationWeek(Guid OrganizationId, string Week, DateTimeOffset Start, DateTimeOffset End);

/// <summary>State events of a week by event type and cause, summed over the organizations of the request.</summary>
public sealed record WeekEventCount(string Week, string EventType, string Cause, int Count);

/// <summary>A subject seen in a period; ActiveAtEnd is false for subjects active only earlier in it.</summary>
public sealed record SubjectInPeriod(Guid Id, string Type, string Key, string? Name, bool ActiveAtEnd, Guid? DeviceId = null);

/// <summary>The latest current assessment of a pair at a moment.</summary>
public sealed record CurrentAssessment(Guid SubjectId, string CheckId, string Mode, string? Result, string? Severity,
    string? ReasonCode, DateTimeOffset ObservedAt);

/// <summary>
/// History of findings for reports and summaries. The finding, finding_event and risk_decision tables belong to this
/// module; other modules read them only here.
/// </summary>
public static class FindingHistory
{
    /// <summary>Event types that change the technical state of a finding.</summary>
    public static readonly string[] StateEvents = ["opened", "reopened", "resolved", "policy_changed", "subject_retired"];

    /// <summary>State events of [start, end) in time order.</summary>
    public static async Task<IReadOnlyList<FindingStateEvent>> StateEventsAsync(DbScope scope, Guid organizationId,
        DateTimeOffset start, DateTimeOffset end, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select e.finding_id, f.check_id, s.type, s.key, s.display_name, e.event_type, e.cause, e.occurred_at,
                   coalesce(a.severity,
                       (select p.severity from assessment p
                        where p.organization_id = f.organization_id and p.subject_id = f.subject_id
                          and p.check_id = f.check_id and p.result = 'fail' and p.evaluated_at <= e.occurred_at
                        order by p.evaluated_at desc, p.id desc limit 1),
                       f.severity),e.assessment_id
            from finding_event e
            join finding f on f.organization_id = e.organization_id and f.id = e.finding_id
            join subject s on s.organization_id = f.organization_id and s.id = f.subject_id
            left join assessment a on a.organization_id = e.organization_id and a.id = e.assessment_id
            where e.organization_id = @org and e.occurred_at >= @start and e.occurred_at < @end
              and e.event_type = any(@state_events)
            order by e.occurred_at, e.id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("start", start);
        command.Parameters.AddWithValue("end", end);
        command.Parameters.AddWithValue("state_events", StateEvents);
        var events = new List<FindingStateEvent>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            events.Add(new FindingStateEvent(reader.GetGuid(0), reader.GetString(1), Subject(reader, 2), reader.GetString(5),
                reader.GetString(6), reader.GetString(8), reader.GetFieldValue<DateTimeOffset>(7), reader.IsDBNull(9) ? null : reader.GetGuid(9)));
        }
        return events;
    }

    /// <summary>
    /// The Atera ticket of each finding that has one, as a number for the report: from the manual link, otherwise from a created ticket
    /// delivery. An empty string means a ticket exists without a number that can be read from its link.
    /// </summary>
    public static async Task<IReadOnlyDictionary<Guid, string>> AteraTicketsAsync(DbScope scope, Guid organizationId, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select f.id, f.atera_ticket_url,
                   (select d.ticket_id from atera_ticket_delivery d
                    where d.organization_id = f.organization_id and d.finding_id = f.id and d.state = 'created'
                    order by d.updated_at desc limit 1)
            from finding f
            where f.organization_id = @org and (f.atera_ticket_url is not null or exists(
                select 1 from atera_ticket_delivery d
                where d.organization_id = f.organization_id and d.finding_id = f.id and d.state = 'created'))
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        var tickets = new Dictionary<Guid, string>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var number = reader.IsDBNull(1) ? null : TicketNumber(reader.GetString(1));
            tickets[reader.GetGuid(0)] = number ?? (reader.IsDBNull(2) ? "" : reader.GetInt64(2).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return tickets;
    }

    /// <summary>The last all-digit path segment of an Atera ticket link; null when the link has none.</summary>
    internal static string? TicketNumber(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return null;
        var segment = uri.Segments.Select(s => s.Trim('/')).LastOrDefault(s => s.Length > 0 && s.All(char.IsAsciiDigit));
        return segment;
    }

    /// <summary>
    /// Findings open at the moment, reconstructed from events: state, workflow and severity before it; by check id, subject
    /// name and key.
    /// </summary>
    public static async Task<IReadOnlyList<OpenFinding>> OpenAtAsync(DbScope scope, Guid organizationId, DateTimeOffset end,
        CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            with state_at_end as (
                select distinct on (e.finding_id) e.finding_id, e.event_type, e.occurred_at
                from finding_event e
                where e.organization_id = @org and e.occurred_at < @end and e.event_type = any(@state_events)
                order by e.finding_id, e.occurred_at desc, e.id desc),
            workflow_at_end as (
                select distinct on (e.finding_id) e.finding_id, e.to_workflow_state
                from finding_event e
                where e.organization_id = @org and e.occurred_at < @end and e.to_workflow_state is not null
                order by e.finding_id, e.occurred_at desc, e.id desc)
            select f.id, f.check_id, s.type, s.key, s.display_name,
                   coalesce(failure.severity, f.severity),
                   coalesce(w.to_workflow_state, 'new'), st.occurred_at, failure.observed_at
            from finding f
            join state_at_end st on st.finding_id = f.id and st.event_type in ('opened', 'reopened')
            join subject s on s.organization_id = f.organization_id and s.id = f.subject_id
            left join workflow_at_end w on w.finding_id = f.id
            left join lateral (
                select p.severity, p.observed_at from assessment p
                where p.organization_id = f.organization_id and p.subject_id = f.subject_id
                  and p.check_id = f.check_id and p.result = 'fail' and p.evaluated_at < @end
                  and p.assessment_scope = 'current' and p.observed_at < @end
                order by p.evaluated_at desc, p.id desc limit 1
            ) failure on true
            where f.organization_id = @org
            order by f.check_id, s.display_name, s.key
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("end", end);
        command.Parameters.AddWithValue("state_events", StateEvents);
        var open = new List<OpenFinding>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            open.Add(new OpenFinding(reader.GetGuid(0), reader.GetString(1), Subject(reader, 2), reader.GetString(5),
                reader.GetString(6), reader.GetFieldValue<DateTimeOffset>(7),
                reader.IsDBNull(8) ? null : reader.GetFieldValue<DateTimeOffset>(8)));
        }
        return open;
    }

    /// <summary>
    /// State events of the given weeks of organizations, by week key, type and cause: the same events that
    /// StateEventsAsync gives the report of that week (05 «Сводка недель по всем клиентам»); only for the read-all scope.
    /// </summary>
    public static async Task<IReadOnlyList<WeekEventCount>> WeeklyEventCountsAsync(DbScope all,
        IReadOnlyList<OrganizationWeek> weeks, CancellationToken ct)
    {
        if (weeks.Count == 0)
        {
            return [];
        }
        await using var command = new NpgsqlCommand("""
            with ranked as (
                select w.week, e.event_type, e.cause,
                       row_number() over (partition by w.week, e.organization_id, e.finding_id
                                          order by e.occurred_at desc, e.id desc) as last_rank,
                       bool_or(e.event_type = 'subject_retired' and s.type in ('device','volume')) over device as retired,
                       row_number() over (partition by w.week, e.organization_id, f.check_id, s.type, coalesce(s.display_name, s.key),
                                                         e.event_type, e.cause order by e.occurred_at, e.id) as opening_rank,
                       count(*) filter (where e.event_type in ('opened','reopened') and e.cause = 'source_change') over device as openings,
                       count(*) filter (where e.event_type in ('opened','reopened') and e.cause = 'source_change')
                           over (partition by w.week, e.organization_id, e.finding_id) as own_openings
                from unnest(@org, @week, @start, @end) as w(organization_id, week, period_start, period_end)
                join finding_event e on e.organization_id = w.organization_id
                 and e.occurred_at >= w.period_start and e.occurred_at < w.period_end
                join finding f on f.organization_id = e.organization_id and f.id = e.finding_id
                join subject s on s.organization_id = f.organization_id and s.id = f.subject_id
                where e.event_type = any(@state_events)
                window device as (partition by w.week, e.organization_id, f.check_id, s.type, coalesce(s.display_name, s.key)))
            select week, event_type, cause, count(*)::int from ranked
            where (event_type = 'opened' and cause = 'source_change' and (not retired or opening_rank = 1))
               or (last_rank = 1 and case
                    when event_type in ('opened','reopened') then cause <> 'source_change'
                    when event_type = 'subject_retired' then openings = own_openings or not retired
                    else true end)
            group by week, event_type, cause
            order by week, event_type, cause
            """, all.Connection, all.Transaction);
        command.Parameters.AddWithValue("org", weeks.Select(w => w.OrganizationId).ToArray());
        command.Parameters.AddWithValue("week", weeks.Select(w => w.Week).ToArray());
        command.Parameters.AddWithValue("start", weeks.Select(w => w.Start.ToUniversalTime()).ToArray());
        command.Parameters.AddWithValue("end", weeks.Select(w => w.End.ToUniversalTime()).ToArray());
        command.Parameters.AddWithValue("state_events", StateEvents);
        var counts = new List<WeekEventCount>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            counts.Add(new WeekEventCount(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetInt32(3)));
        }
        return counts;
    }

    public static async Task<List<VerifiedFindingEvent>> VerifiedEventsAsync(DbScope all, IReadOnlyList<OrganizationWeek> weeks,
        DateTimeOffset? before, Guid beforeId, Guid beforeOrganization, int take, CancellationToken ct)
    {
        if (weeks.Count == 0) return [];
        await using var command = new NpgsqlCommand("""
            select e.id, e.organization_id, f.id, f.check_id, coalesce(s.display_name, s.key), e.occurred_at
            from unnest(@org, @start, @end) as w(organization_id, period_start, period_end)
            join finding_event e on e.organization_id = w.organization_id
             and e.occurred_at >= w.period_start and e.occurred_at < w.period_end
            join finding f on f.organization_id = e.organization_id and f.id = e.finding_id
            join subject s on s.organization_id = f.organization_id and s.id = f.subject_id
            where e.event_type = 'resolved' and e.cause = 'source_change'
              and not exists (
                  select 1 from finding_event later
                  where later.organization_id = e.organization_id and later.finding_id = e.finding_id
                    and later.event_type = any(@state_events) and later.occurred_at < w.period_end
                    and (later.occurred_at, later.id) > (e.occurred_at, e.id))
              and (@first_page or (e.occurred_at, e.id, e.organization_id) < (@before, @id, @organization))
            order by e.occurred_at desc, e.id desc, e.organization_id desc limit @take
            """, all.Connection, all.Transaction);
        command.Parameters.AddWithValue("org", weeks.Select(w => w.OrganizationId).ToArray());
        command.Parameters.AddWithValue("start", weeks.Select(w => w.Start.ToUniversalTime()).ToArray());
        command.Parameters.AddWithValue("end", weeks.Select(w => w.End.ToUniversalTime()).ToArray());
        command.Parameters.AddWithValue("state_events", StateEvents);
        command.Parameters.AddWithValue("first_page", before is null);
        command.Parameters.AddWithValue("before", before ?? DateTimeOffset.UnixEpoch);
        command.Parameters.AddWithValue("id", beforeId);
        command.Parameters.AddWithValue("organization", beforeOrganization);
        command.Parameters.AddWithValue("take", take);
        var items = new List<VerifiedFindingEvent>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            items.Add(new(reader.GetGuid(0), reader.GetGuid(1), reader.GetGuid(2), reader.GetString(3), reader.GetString(4),
                reader.GetFieldValue<DateTimeOffset>(5)));
        return items;
    }

    /// <summary>Open findings by severity of every organization that has one; only for the read-all scope.</summary>
    public static async Task<IReadOnlyDictionary<Guid, OpenCounts>> OpenCountsAsync(DbScope all, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select organization_id, (count(*) filter (where severity = 'critical'))::int,
                   (count(*) filter (where severity = 'warning'))::int
            from finding where technical_state = 'open'
            group by organization_id
            """, all.Connection, all.Transaction);
        var counts = new Dictionary<Guid, OpenCounts>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            counts[reader.GetGuid(0)] = new OpenCounts(reader.GetInt32(1), reader.GetInt32(2));
        }
        return counts;
    }

    internal static FindingSubject Subject(NpgsqlDataReader reader, int first) =>
        new(reader.GetString(first), reader.GetString(first + 1), reader.IsDBNull(first + 2) ? null : reader.GetString(first + 2));
}

/// <summary>Risk decisions for reports; the risk_decision table belongs to this module.</summary>
public static class RiskDecisions
{
    /// <summary>The last decision of every finding made before the moment.</summary>
    public static async Task<IReadOnlyList<LatestDecision>> LatestBeforeAsync(DbScope scope, Guid organizationId,
        DateTimeOffset end, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct on (d.finding_id) d.finding_id, f.check_id, s.type, s.key, s.display_name, d.decision, d.reason,
                   d.review_at, d.decided_by, d.decided_at
            from risk_decision d
            join finding f on f.organization_id = d.organization_id and f.id = d.finding_id
            join subject s on s.organization_id = f.organization_id and s.id = f.subject_id
            where d.organization_id = @org and d.decided_at < @end
            order by d.finding_id, d.decided_at desc, d.id desc
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("end", end);
        var decisions = new List<LatestDecision>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            decisions.Add(new LatestDecision(reader.GetGuid(0), reader.GetString(1), FindingHistory.Subject(reader, 2),
                reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetString(6),
                reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7), reader.GetGuid(8),
                reader.GetFieldValue<DateTimeOffset>(9)));
        }
        return decisions;
    }
}

/// <summary>Assessments for the coverage of 05 «Отчёт и покрытие»; the assessment table belongs to this module.</summary>
public static partial class Assessments
{
    /// <summary>The latest current assessment of every pair evaluated at the moment or earlier.</summary>
    public static async Task<IReadOnlyList<CurrentAssessment>> LatestAsync(DbScope scope, Guid organizationId,
        DateTimeOffset at, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct on (a.subject_id, a.check_id) a.subject_id, a.check_id, a.assessment_mode, a.result,
                   a.severity, a.reason_code, a.observed_at
            from assessment a
            where a.organization_id = @org and a.assessment_scope = 'current' and a.evaluated_at <= @at
            order by a.subject_id, a.check_id, a.evaluated_at desc, a.id desc
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("at", at);
        var latest = new List<CurrentAssessment>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            latest.Add(new CurrentAssessment(reader.GetGuid(0), reader.GetString(1), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3), reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.IsDBNull(5) ? null : reader.GetString(5), reader.GetFieldValue<DateTimeOffset>(6)));
        }
        return latest;
    }

    /// <summary>Pairs with a current pass or fail observed in [start, end).</summary>
    public static async Task<IReadOnlyList<(Guid SubjectId, string CheckId)>> DeterminedAsync(DbScope scope,
        Guid organizationId, DateTimeOffset start, DateTimeOffset end, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select distinct subject_id, check_id from assessment
            where organization_id = @org and assessment_scope = 'current' and result in ('pass', 'fail')
              and observed_at >= @start and observed_at < @end
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("start", start);
        command.Parameters.AddWithValue("end", end);
        var pairs = new List<(Guid, string)>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            pairs.Add((reader.GetGuid(0), reader.GetString(1)));
        }
        return pairs;
    }
}

/// <summary>Subjects for the coverage; the subject table belongs to this module.</summary>
public static class Subjects
{
    /// <summary>Subjects of the types seen by the moment and not retired before the start of the period.</summary>
    public static async Task<IReadOnlyList<SubjectInPeriod>> InPeriodAsync(DbScope scope, Guid organizationId,
        IReadOnlyList<string> types, DateTimeOffset from, DateTimeOffset at, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select id, type, key, display_name, (retired_at is null or retired_at > @at) and first_seen_at <= @at, device_id
            from subject
            where organization_id = @org and type = any(@types)
              and first_seen_at <= @at and (retired_at is null or retired_at > @from)
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", organizationId);
        command.Parameters.AddWithValue("types", types.ToArray());
        command.Parameters.AddWithValue("at", at);
        command.Parameters.AddWithValue("from", from);
        var subjects = new List<SubjectInPeriod>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            subjects.Add(new SubjectInPeriod(reader.GetGuid(0), reader.GetString(1), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetBoolean(4), reader.IsDBNull(5) ? null : reader.GetGuid(5)));
        }
        return subjects;
    }
}
