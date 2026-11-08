using System.Globalization;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

public sealed record RevisionCreateBody(DateTimeOffset? PeriodStart, DateTimeOffset PeriodEnd, IReadOnlyList<Guid> PerformerIds);
public sealed record RevisionChecklistItemDto(string Key, string Status, string? Note);
public sealed record RevisionDeviceDto(string Kind, string Name, string? Model, string? Version, string Action, string? Note);
public sealed record RevisionRecommendationInputDto(Guid? Id, string Text, string Status);
/// <summary>Informational: the policy only reported the check at period end; its pairs stay unknown (INV-314), the flag says why.</summary>
public sealed record RevisionMetricDto(string CheckId, int Pass, int Fail, int Unknown, bool Manual = false, bool Informational = false);
public sealed record RevisionMetricInputDto(string CheckId, int Pass, int Fail, int Unknown);
public sealed record RevisionUpdateBody(DateTimeOffset PeriodEnd, IReadOnlyList<Guid> PerformerIds, IReadOnlyList<string> Work,
    IReadOnlyList<RevisionChecklistItemDto> Checklist, IReadOnlyList<RevisionDeviceDto> Devices,
    IReadOnlyList<RevisionRecommendationInputDto> Recommendations, IReadOnlyList<RevisionMetricInputDto> PreviousMetrics);
public sealed record RevisionPerformerDto(Guid Id, string? Name);
public sealed record RevisionRecommendationDto(Guid Id, string Text, string Status, Guid CreatedInRevisionId, DateTimeOffset UpdatedAt);
public sealed record RevisionDto(Guid Id, string Number, string State, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd,
    IReadOnlyList<Guid> PerformerIds, IReadOnlyList<string> Work, IReadOnlyList<RevisionChecklistItemDto> Checklist,
    IReadOnlyList<RevisionDeviceDto> Devices, IReadOnlyList<RevisionPerformerDto> Performers,
    IReadOnlyList<RevisionRecommendationDto> Recommendations, IReadOnlyList<RevisionMetricDto> Metrics,
    IReadOnlyList<RevisionMetricDto> PreviousMetrics, string? PreviousNumber, DateTimeOffset CreatedAt, Guid CreatedBy,
    DateTimeOffset? FinalizedAt, Guid? FinalizedBy, int Revision, RevisionBackupsDto? Backups = null, RevisionDirectoryDto? Directory = null);
public sealed record RevisionBackupsDto(int Total, int Ok, int Failed, int Unknown, DateTimeOffset? LastRestoreTestAt);
public sealed record RevisionDirectoryDto(DateTimeOffset ObservedAt, bool Complete, int InactiveDays, int Users, int StaleUsers, int Computers,
    int StaleComputers, int Admins);
public sealed record RevisionSummaries(RevisionBackupsDto? Backups, RevisionDirectoryDto? Directory);
/// <summary>
/// What a final revision report is rendered from, stored as JSON when the revision is finalized. InformationalChecks are the metric
/// checks the policy only reported at the end of the period; Layout is the report layout written at finalizing (1 for every
/// snapshot stored before the field existed, so those render as they did).
/// </summary>
public sealed record RevisionSnapshot(RevisionDto Revision, string OrganizationName, string Language, string Timezone,
    IReadOnlyList<string>? InformationalChecks = null, int Layout = 1);
public sealed record RevisionSummaryDto(Guid Id, string Number, string State, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd,
    DateTimeOffset? FinalizedAt);

/// <summary>
/// The half-yearly security revision of a customer (05 «Полугодовая ревизия»): one draft at a time, technician sections,
/// recommendations that carry over until closed explicitly, and metrics counted on periodEnd and stored on finalizing.
/// </summary>
public static class Revisions
{
    /// <summary>The checks whose pairs are counted (contract METRIC_CHECKS).</summary>
    public static readonly string[] MetricChecks =
        ["SYS-003", "SYS-002", "WIN-002", "WIN-003", "WIN-008", "M365-001", "M365-003", "M365-007", "DNS-002", "SYS-004", "SYS-005", "SYS-006", "SYS-010"];
    private static readonly string[] OpenStates = ["open", "in_progress"];

    public static void Map(WebApplication app)
    {
        var org = app.MapGroup("/api/v1/organizations/{organizationId:guid}");
        org.MapGet("/revisions", ListAsync).RequireStaff(StaffRoles.All);
        org.MapPost("/revisions", CreateAsync).RequireStaff(StaffRoles.Work);
        org.MapGet("/revisions/{revisionId:guid}", GetAsync).RequireStaff(StaffRoles.All);
        org.MapPut("/revisions/{revisionId:guid}", UpdateAsync).RequireStaff(StaffRoles.Work);
        org.MapPost("/revisions/{revisionId:guid}/finalize", FinalizeAsync).RequireStaff(StaffRoles.Work);
        org.MapGet("/revisions/{revisionId:guid}/print", PrintAsync).RequireStaff(StaffRoles.All);
    }

    /// <summary>
    /// Pass, fail and unknown per metric check at the end of the period: only active pairs the policy assesses or reports;
    /// a pair that is not fresh, has no result or is informational is unknown, never pass.
    /// </summary>
    public static IReadOnlyList<RevisionMetricDto> Metrics(CoverageResult coverage) => MetricChecks.Select(check =>
    {
        var pairs = coverage.Rows.Where(r => r.CheckId == check && r.ActiveAtEnd && r.Category is "required" or "informational").ToList();
        var pass = pairs.Count(r => r is { Category: "required", Fresh: true, Result: "pass" });
        var fail = pairs.Count(r => r is { Category: "required", Fresh: true, Result: "fail" });
        return new RevisionMetricDto(check, pass, fail, pairs.Count - pass - fail);
    }).Where(m => m.Pass + m.Fail + m.Unknown > 0).ToList();

    /// <summary>
    /// The metric checks the policy only reports at the end of the period: their pairs stay unknown in <see cref="Metrics"/>
    /// (INV-314), and the report from layout 2 names them apart instead of counting them as «Ikke målt».
    /// </summary>
    public static IReadOnlyList<string> InformationalMetricChecks(CoverageResult coverage) => MetricChecks.Where(check =>
        coverage.Rows.Any(r => r is { ActiveAtEnd: true, Category: "informational" } && r.CheckId == check)
        && !coverage.Rows.Any(r => r is { ActiveAtEnd: true, Category: "required" } && r.CheckId == check)).ToList();

    /// <summary>
    /// Marks the metrics of the checks that were only informational; the counts stay as they are. A final revision has no such
    /// list when its snapshot was stored before the list existed: then nothing is marked.
    /// </summary>
    private static List<RevisionMetricDto> MarkInformational(IEnumerable<RevisionMetricDto> metrics, IReadOnlyCollection<string>? checks) =>
        metrics.Select(m => m with { Informational = checks?.Contains(m.CheckId) == true }).ToList();

    private sealed record Row(Guid Id, int Year, int Seq, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd, string State,
        Guid[] PerformerIds, string? Performers, string Work, string Checklist, string Devices, string? Metrics, string ManualPrevious,
        DateTimeOffset CreatedAt, Guid CreatedBy, DateTimeOffset? FinalizedAt, Guid? FinalizedBy, int Revision, string? Summaries,
        string? SnapshotInformational)
    {
        public string Number => $"{Seq}-{Year}";

        /// <summary>The informational metric checks stored with the snapshot of a final revision; null without that list.</summary>
        public IReadOnlyList<string>? InformationalChecks => SnapshotInformational is { } json ? Read<List<string>?>(json) : null;
    }

    private const string Columns = """
        id, year, seq, period_start, period_end, state, performer_ids, performers::text, work::text, checklist::text, devices::text,
        metrics::text, manual_previous_metrics::text, created_at, created_by, finalized_at, finalized_by, revision, summaries::text,
        (snapshot -> 'informationalChecks')::text
        """;

    private static async Task<List<Row>> RowsAsync(DbScope scope, string where, CancellationToken ct, params (string, object)[] values)
    {
        await using var command = new NpgsqlCommand($"select {Columns} from revision where organization_id = @org {where}",
            scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        var rows = new List<Row>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            string? Text(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
            DateTimeOffset? Time(int i) => reader.IsDBNull(i) ? null : reader.GetFieldValue<DateTimeOffset>(i);
            rows.Add(new Row(reader.GetGuid(0), reader.GetInt32(1), reader.GetInt32(2), reader.GetFieldValue<DateTimeOffset>(3),
                reader.GetFieldValue<DateTimeOffset>(4), reader.GetString(5), reader.GetFieldValue<Guid[]>(6), Text(7), reader.GetString(8),
                reader.GetString(9), reader.GetString(10), Text(11), reader.GetString(12), reader.GetFieldValue<DateTimeOffset>(13),
                reader.GetGuid(14), Time(15), reader.IsDBNull(16) ? null : reader.GetGuid(16), reader.GetInt32(17), Text(18), Text(19)));
        }
        return rows;
    }

    private static async Task<Row> RequireAsync(DbScope scope, Guid id, bool forUpdate, CancellationToken ct) =>
        (await RowsAsync(scope, "and id = @id" + (forUpdate ? " for update" : ""), ct, ("id", id))).SingleOrDefault()
        ?? throw new ApiProblemException(ProblemCodes.NotFound);

    /// <summary>The latest final revision before this one (by the end of its period).</summary>
    private static async Task<Row?> PreviousAsync(DbScope scope, DateTimeOffset before, CancellationToken ct) =>
        (await RowsAsync(scope, "and state = 'final' and period_end <= @before order by period_end desc limit 1", ct,
            ("before", before))).SingleOrDefault();

    private static async Task<int> ExecuteAsync(DbScope scope, string sql, CancellationToken ct, params (string Name, object? Value)[] values)
    {
        await using var command = new NpgsqlCommand(sql, scope.Connection, scope.Transaction);
        foreach (var (name, value) in values)
        {
            if (value is string json && name.EndsWith("_json", StringComparison.Ordinal))
                command.Parameters.Add(new NpgsqlParameter(name, NpgsqlDbType.Jsonb) { Value = json });
            else command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }
        return await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task<List<RevisionRecommendationDto>> RecommendationsAsync(DbScope scope, Guid revisionId, CancellationToken ct)
    {
        // Open ones of the organization plus those this revision created or closed.
        await using var command = new NpgsqlCommand("""
            select id, text, status, created_revision_id, updated_at from revision_recommendation
            where organization_id = @org and (status in ('open', 'in_progress') or updated_revision_id = @revision)
            order by updated_at, id
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("org", scope.OrganizationId!.Value);
        command.Parameters.AddWithValue("revision", revisionId);
        var result = new List<RevisionRecommendationDto>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            result.Add(new(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetGuid(3), reader.GetFieldValue<DateTimeOffset>(4)));
        return result;
    }

    private static T Read<T>(string json) => JsonSerializer.Deserialize<T>(json, ApiJson.Options)!;
    private static string Json(object value) => JsonSerializer.Serialize(value, ApiJson.Options);

    private static async Task<RevisionDto> DtoAsync(DbScope scope, Row row, CancellationToken ct) => (await ReadAsync(scope, row, ct)).Dto;

    /// <summary>The revision and, when it was counted now (a draft), the metric checks that were only informational.</summary>
    private static async Task<(RevisionDto Dto, IReadOnlyList<string>? Informational)> ReadAsync(DbScope scope, Row row, CancellationToken ct)
    {
        // A final revision keeps what it had; a draft counts again at the end of its period on every read.
        CoverageResult? coverage = row.Metrics is null || row.Summaries is null
            ? await Coverage.PeriodAsync(scope, scope.OrganizationId!.Value, row.PeriodStart, row.PeriodEnd, ct) : null;
        var informational = coverage is null ? null : InformationalMetricChecks(coverage);
        // Which metric checks were only informational: a draft by its policy at periodEnd, a final revision as its snapshot kept it.
        var metrics = row.Metrics is { } stored ? MarkInformational(Read<List<RevisionMetricDto>>(stored), row.InformationalChecks)
            : MarkInformational(Metrics(coverage!), informational);
        var summaries = row.Summaries is { } kept ? Read<RevisionSummaries>(kept) : await SummariesAsync(scope, row.PeriodEnd, coverage!, ct);
        var previous = await PreviousAsync(scope, row.PeriodStart, ct);
        // Numbers a technician entered from the old workbook are never informational.
        var previousMetrics = previous?.Metrics is { } earlier ? MarkInformational(Read<List<RevisionMetricDto>>(earlier), previous.InformationalChecks)
            : Read<List<RevisionMetricInputDto>>(row.ManualPrevious).Select(m => new RevisionMetricDto(m.CheckId, m.Pass, m.Fail, m.Unknown, true)).ToList();
        if (coverage is not null)
        {
            // A check that left the policy since the last revision is not reported, not even as «not measured».
            var (_, text) = await Policies.AtAsync(scope, scope.OrganizationId!.Value, row.PeriodEnd, ct);
            using var policy = JsonDocument.Parse(text);
            previousMetrics = previousMetrics.Where(m => Sikkerheit.Host.Assessment.PolicyImpact.Active(policy.RootElement, m.CheckId)).ToList();
        }
        var performers = row.Performers is { } names ? Read<List<RevisionPerformerDto>>(names)
            : (await StaffDirectory.NamesAsync(scope, row.PerformerIds, ct)) is var found
                ? row.PerformerIds.Select(id => new RevisionPerformerDto(id, found.GetValueOrDefault(id))).ToList() : [];
        return (new RevisionDto(row.Id, row.Number, row.State, row.PeriodStart, row.PeriodEnd, row.PerformerIds, Read<List<string>>(row.Work),
            Read<List<RevisionChecklistItemDto>>(row.Checklist), Read<List<RevisionDeviceDto>>(row.Devices), performers,
            await RecommendationsAsync(scope, row.Id, ct), metrics, previousMetrics, previous?.Number, row.CreatedAt, row.CreatedBy,
            row.FinalizedAt, row.FinalizedBy, row.Revision, summaries.Backups, summaries.Directory), informational);
    }

    /// <summary>
    /// The backup jobs (the same per-job judgment as the report snapshot v8) and the Active Directory counts without names
    /// (SYS-011/SYS-012 inputs) at the end of the period; null where the client has no such source.
    /// </summary>
    private static async Task<RevisionSummaries> SummariesAsync(DbScope scope, DateTimeOffset end, CoverageResult coverage, CancellationToken ct)
    {
        var org = scope.OrganizationId!.Value;
        var jobs = await ReportBackupData.ReadAsync(scope, org, end, coverage, ct);
        var backups = jobs is { Jobs.Count: > 0 }
            ? new RevisionBackupsDto(jobs.Jobs.Count, jobs.Ok, jobs.Failed, jobs.Unknown, jobs.Jobs.Max(j => j.RestoreTestedAt)) : null;
        RevisionDirectoryDto? directory = null;
        if (await Assessment.DirectoryUploads.EvidenceAsync(scope, ct) is { } evidence)
        {
            var (_, configuration) = await Policies.AtAsync(scope, org, end, ct);
            using var policy = JsonDocument.Parse(configuration);
            var days = policy.RootElement.GetProperty("checks").TryGetProperty("SYS-011", out var check)
                ? check.GetProperty("parameters").GetProperty("inactiveDays").GetInt32() : 90;
            var accounts = evidence["accounts"]!.AsArray().Select(a => new Assessment.DirectoryAccount(a!["kind"]!.GetValue<string>(),
                a["enabled"]!.GetValue<bool>(), Time(a["lastLogonAt"]), Time(a["createdAt"]), a["privileged"]!.GetValue<bool>())).ToList();
            var enabled = accounts.Where(a => a.Enabled).ToList();
            directory = new RevisionDirectoryDto(DateTimeOffset.Parse(evidence["observedAt"]!.GetValue<string>(), CultureInfo.InvariantCulture),
                evidence["complete"]!.GetValue<bool>(), days, enabled.Count(a => a.Kind == "user"),
                enabled.Count(a => a.Kind == "user" && Assessment.DirectoryRules.Stale(a, days, end)), enabled.Count(a => a.Kind == "computer"),
                enabled.Count(a => a.Kind == "computer" && Assessment.DirectoryRules.Stale(a, days, end)),
                enabled.Count(a => a.Kind == "user" && a.Privileged));
        }
        return new RevisionSummaries(backups, directory);

        static DateTimeOffset? Time(System.Text.Json.Nodes.JsonNode? value) =>
            value is null ? null : DateTimeOffset.Parse(value.GetValue<string>(), CultureInfo.InvariantCulture);
    }

    private static IResult Answer(HttpContext http, RevisionDto dto, int status = StatusCodes.Status200OK)
    {
        http.Response.Headers.ETag = $"\"{dto.Revision}\"";
        return Results.Json(dto, ApiJson.Options, statusCode: status);
    }

    private static async Task RequireStaffAsync(DbScope scope, IReadOnlyList<Guid> ids, CancellationToken ct)
    {
        var known = await StaffDirectory.NamesAsync(scope, ids, ct);
        if (ids.Any(id => !known.ContainsKey(id)))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "performerIds must be staff members who have signed in");
    }

    private static async Task<IResult> ListAsync(Guid organizationId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var rows = await RowsAsync(scope, "order by period_end desc, id desc limit 100", ct);
        return Results.Json(new Page<RevisionSummaryDto>(rows.Select(r => new RevisionSummaryDto(r.Id, r.Number, r.State, r.PeriodStart,
            r.PeriodEnd, r.FinalizedAt)).ToList(), null), ApiJson.Options);
    }

    private static async Task<IResult> GetAsync(Guid organizationId, Guid revisionId, HttpContext http, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        return Answer(http, await DtoAsync(scope, await RequireAsync(scope, revisionId, false, ct), ct));
    }

    private static async Task<IResult> CreateAsync(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var body = (await bodies.ReadAsync<RevisionCreateBody>(http, "RevisionCreate")).Value;
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        // The organization row serializes creation: one draft and one number at a time.
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: true, ct);
        OrganizationEndpoints.RequireActive(organization);
        if ((await RowsAsync(scope, "and state = 'draft'", ct)).Count > 0)
            throw new ApiProblemException(ProblemCodes.WorkflowTransitionForbidden, "the customer already has a draft revision");
        var previous = await PreviousAsync(scope, DateTimeOffset.MaxValue, ct);
        var start = previous?.PeriodEnd ?? body.PeriodStart
            ?? throw new ApiProblemException(ProblemCodes.ValidationFailed, "periodStart is required for the first revision");
        if (previous is not null && body.PeriodStart is { } given && given != previous.PeriodEnd)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "a revision starts where the previous final revision ended");
        if (body.PeriodEnd <= start || body.PeriodEnd - start > TimeSpan.FromDays(400))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "periodEnd must be after periodStart and within 400 days");
        await RequireStaffAsync(scope, body.PerformerIds, ct);
        var year = TimeZoneInfo.ConvertTime(body.PeriodEnd, TimeZoneInfo.FindSystemTimeZoneById(organization.Timezone)).Year;
        await using var next = new NpgsqlCommand("select coalesce(max(seq), 0) + 1 from revision where organization_id = @org and year = @year",
            scope.Connection, scope.Transaction);
        next.Parameters.AddWithValue("org", organizationId);
        next.Parameters.AddWithValue("year", year);
        var seq = (int)(await next.ExecuteScalarAsync(ct))!;
        var id = Guid.CreateVersion7();
        await ExecuteAsync(scope, """
            insert into revision(organization_id, id, year, seq, period_start, period_end, state, performer_ids, created_at, created_by, updated_at)
            values (@org, @id, @year, @seq, @start, @end, 'draft', @performers, @now, @by, @now)
            """, ct, ("org", organizationId), ("id", id), ("year", year), ("seq", seq), ("start", start), ("end", body.PeriodEnd),
            ("performers", body.PerformerIds.ToArray()), ("now", now), ("by", actor.EntraUserId));
        AuditLog.Staff(scope, actor, "revision.create", "revision", id.ToString(), http.TraceIdentifier);
        var dto = await DtoAsync(scope, await RequireAsync(scope, id, false, ct), ct);
        await scope.CommitAsync(ct);
        return Answer(http, dto, StatusCodes.Status201Created);
    }

    private static Row RequireDraft(Row row, HttpContext http)
    {
        var ifMatch = http.Request.Headers.IfMatch.ToString();
        if (ifMatch.Length == 0) throw new ApiProblemException(ProblemCodes.IfMatchRequired);
        if (ifMatch != $"\"{row.Revision}\"") throw new ApiProblemException(ProblemCodes.RevisionMismatch, $"current revision is {row.Revision}");
        if (row.State != "draft") throw new ApiProblemException(ProblemCodes.WorkflowTransitionForbidden, "a final revision is immutable");
        return row;
    }

    private static async Task<IResult> UpdateAsync(Guid organizationId, Guid revisionId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var body = (await bodies.ReadAsync<RevisionUpdateBody>(http, "RevisionUpdate")).Value;
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct));
        var row = RequireDraft(await RequireAsync(scope, revisionId, forUpdate: true, ct), http);
        if (body.PeriodEnd <= row.PeriodStart || body.PeriodEnd - row.PeriodStart > TimeSpan.FromDays(400))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "periodEnd must be after periodStart and within 400 days");
        if (body.Checklist.Select(c => c.Key).Distinct(StringComparer.Ordinal).Count() != body.Checklist.Count
            || body.PreviousMetrics.Select(m => m.CheckId).Distinct(StringComparer.Ordinal).Count() != body.PreviousMetrics.Count)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "checklist keys and metric checks must be distinct");
        if (body.PreviousMetrics.Count > 0 && await PreviousAsync(scope, row.PeriodStart, ct) is not null)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "previous metrics come from the previous revision");
        await RequireStaffAsync(scope, body.PerformerIds, ct);
        var current = await RecommendationsAsync(scope, row.Id, ct);
        var given = body.Recommendations.Where(r => r.Id is not null).Select(r => r.Id!.Value).ToList();
        if (given.Distinct().Count() != given.Count || given.Any(id => current.All(c => c.Id != id)))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "recommendation ids must be distinct and belong to the customer");
        if (current.Where(c => OpenStates.Contains(c.Status) || c.CreatedInRevisionId == row.Id).Any(c => !given.Contains(c.Id)))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "an open recommendation cannot be left out; close it as done or dropped");
        foreach (var input in body.Recommendations)
        {
            if (input.Id is { } id)
            {
                var before = current.Single(c => c.Id == id);
                if (before.Text != input.Text || before.Status != input.Status)
                    await ExecuteAsync(scope, """
                        update revision_recommendation set text = @text, status = @status, updated_revision_id = @revision,
                            updated_at = @now, updated_by = @by where organization_id = @org and id = @id
                        """, ct, ("text", input.Text), ("status", input.Status), ("revision", row.Id), ("now", now),
                        ("by", actor.EntraUserId), ("org", organizationId), ("id", id));
            }
            else
            {
                await ExecuteAsync(scope, """
                    insert into revision_recommendation(organization_id, id, text, status, created_revision_id, updated_revision_id, updated_at, updated_by)
                    values (@org, @id, @text, @status, @revision, @revision, @now, @by)
                    """, ct, ("org", organizationId), ("id", Guid.CreateVersion7()), ("text", input.Text), ("status", input.Status),
                    ("revision", row.Id), ("now", now), ("by", actor.EntraUserId));
            }
        }
        await ExecuteAsync(scope, """
            update revision set period_end = @end, performer_ids = @performers, work = @work_json, checklist = @checklist_json,
                devices = @devices_json, manual_previous_metrics = @previous_json, updated_at = @now, revision = revision + 1
            where organization_id = @org and id = @id
            """, ct, ("end", body.PeriodEnd), ("performers", body.PerformerIds.ToArray()), ("work_json", Json(body.Work)),
            ("checklist_json", Json(body.Checklist)), ("devices_json", Json(body.Devices)), ("previous_json", Json(body.PreviousMetrics)),
            ("now", now), ("org", organizationId), ("id", row.Id));
        AuditLog.Staff(scope, actor, "revision.update", "revision", row.Id.ToString(), http.TraceIdentifier);
        var dto = await DtoAsync(scope, await RequireAsync(scope, row.Id, false, ct), ct);
        await scope.CommitAsync(ct);
        return Answer(http, dto);
    }

    private static async Task<IResult> FinalizeAsync(Guid organizationId, Guid revisionId, HttpContext http, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct));
        var row = RequireDraft(await RequireAsync(scope, revisionId, forUpdate: true, ct), http);
        if (row.PeriodEnd > now) throw new ApiProblemException(ProblemCodes.ValidationFailed, "periodEnd must not be in the future");
        var (draft, informational) = await ReadAsync(scope, row, ct);
        var organization = (await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct))!;
        var final = draft with { State = "final", FinalizedAt = now, FinalizedBy = actor.EntraUserId, Revision = row.Revision + 1 };
        // The report of a final revision is rendered from this snapshot in the layout it was finalized with.
        var snapshot = new RevisionSnapshot(final, organization.Name, organization.ReportLanguage, organization.Timezone,
            informational ?? [], RevisionReportHtml.CurrentLayout);
        await ExecuteAsync(scope, """
            update revision set state = 'final', metrics = @metrics_json, performers = @performers_json, snapshot = @snapshot_json,
                summaries = @summaries_json,
                finalized_at = @now, finalized_by = @by, updated_at = @now, revision = revision + 1
            where organization_id = @org and id = @id
            """, ct, ("metrics_json", Json(draft.Metrics)), ("summaries_json", Json(new RevisionSummaries(draft.Backups, draft.Directory))), ("performers_json", Json(draft.Performers)), ("snapshot_json", Json(snapshot)),
            ("now", now), ("by", actor.EntraUserId), ("org", organizationId), ("id", row.Id));
        AuditLog.Staff(scope, actor, "revision.finalize", "revision", row.Id.ToString(), http.TraceIdentifier);
        var dto = await DtoAsync(scope, await RequireAsync(scope, row.Id, false, ct), ct);
        await scope.CommitAsync(ct);
        return Answer(http, dto);
    }

    /// <summary>
    /// The report as a separate document for print (05): a final revision only from its stored snapshot, a draft from what it
    /// reads now, marked as a draft. Every read is audited, as for reports.
    /// </summary>
    private static async Task PrintAsync(Guid organizationId, Guid revisionId, HttpContext http, DbScopes scopes, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var row = await RequireAsync(scope, revisionId, false, ct);
        RevisionReportModel model;
        if (row.State == "final")
        {
            await using var read = new NpgsqlCommand("select snapshot::text from revision where organization_id = @org and id = @id",
                scope.Connection, scope.Transaction);
            read.Parameters.AddWithValue("org", organizationId);
            read.Parameters.AddWithValue("id", revisionId);
            var snapshot = Read<RevisionSnapshot>((string)(await read.ExecuteScalarAsync(ct))!);
            // «Rapporten lages alltid slik den var da den ble fullført»: the layout stored with the snapshot, 1 before it existed.
            model = new RevisionReportModel(snapshot.Revision, snapshot.OrganizationName, snapshot.Language, snapshot.Timezone, Draft: false,
                snapshot.Layout, snapshot.InformationalChecks);
        }
        else
        {
            var (draft, informational) = await ReadAsync(scope, row, ct);
            model = new RevisionReportModel(draft, organization.Name, organization.ReportLanguage, organization.Timezone, Draft: true,
                RevisionReportHtml.CurrentLayout, informational);
        }
        var content = System.Text.Encoding.UTF8.GetBytes(RevisionReportHtml.Build(model));
        AuditLog.Staff(scope, actor, "revision.download", "revision", revisionId.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        var headers = http.Response.Headers;
        headers.ContentType = "text/html; charset=utf-8";
        headers.ContentDisposition = $"inline; filename=\"revision-{revisionId}.html\"";
        headers.XContentTypeOptions = "nosniff";
        headers.ContentSecurityPolicy = ReportEndpoints.PrintContentSecurityPolicy;
        headers.XFrameOptions = "SAMEORIGIN";
        headers["Referrer-Policy"] = "no-referrer";
        headers.CacheControl = "private, no-store";
        http.Response.ContentLength = content.Length;
        await http.Response.Body.WriteAsync(content, ct);
    }

    // Organization data: export and deletion (recommendations before revisions).
    public static Task ExportAsync(DbScope scope, TableRowsWriter write, CancellationToken ct) =>
        OrganizationRows.ExportAsync(scope, [("revision", "period_end, id"), ("revision_recommendation", "updated_at, id")], write, ct);

    public static Task DeleteOrganizationDataAsync(DbScope scope, CancellationToken ct) =>
        OrganizationRows.DeleteAsync(scope, ["revision_recommendation", "revision"], ct);
}
