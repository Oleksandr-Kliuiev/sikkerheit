using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

public sealed record ReportDto(Guid Id, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd, string Timezone, string Language,
    string State, string Format, string? FailureCode, ReportSummary? Summary, string Kind, int Version, Guid? ReplacesReportId,
    Guid? ReplacedByReportId, ReportComposition? Composition, DateTimeOffset CreatedAt, Guid? CreatedBy)
{
    public static ReportDto From(Report r, Guid? replacedBy = null) =>
        new(r.Id, r.PeriodStart, r.PeriodEnd, r.Timezone, r.Language, r.State, r.Format, r.FailureCode,
            r.State == "ready" && r.Summary is not null ? JsonSerializer.Deserialize<ReportSummary>(r.Summary, ApiJson.Options) : null, r.Kind,
            r.Version, r.ReplacesReportId, replacedBy,
            r.Composition is null ? null : JsonSerializer.Deserialize<ReportComposition>(r.Composition, ApiJson.Options), r.CreatedAt, r.CreatedBy);
}

public sealed record ReportCreateBody(DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd, string Format, string Kind,
    ReportComposition? Composition = null, Guid? ReplacesReportId = null);

/// <summary>listReports, createReport, downloadReport and printReport (05 «API портала», «Выдача файлов»).</summary>
public static class ReportEndpoints
{
    public const string ContentSecurityPolicy = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:";
    // A separate response document keeps the style of an immutable report independent of the portal version.
    // Same origin and modals let the parent invoke print(); scripts, forms, top navigation and external resources stay blocked.
    public const string PrintContentSecurityPolicy = "sandbox allow-same-origin allow-modals; default-src 'none'; "
        + "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

    public static void Map(IEndpointRouteBuilder app)
    {
        var org = app.MapGroup("/api/v1/organizations/{organizationId:guid}");
        org.MapGet("/reports", List).RequireStaff(StaffRoles.All);
        org.MapPost("/reports", Create).RequireStaff(StaffRoles.Work);
        org.MapPost("/reports/preview", ReportPreviews.Create).RequireStaff(StaffRoles.Work);
        org.MapGet("/reports/preview", ReportPreviews.Get).RequireStaff(StaffRoles.Work);
        org.MapGet("/reports/{reportId:guid}/download", Download).RequireStaff(StaffRoles.All);
        org.MapGet("/reports/{reportId:guid}/print", Print).RequireStaff(StaffRoles.All);
    }

    private static async Task<IResult> List(Guid organizationId, DbScopes scopes, Cursors cursors, string? cursor,
        string? limit, CancellationToken ct)
    {
        var size = OrganizationEndpoints.Limit(limit);
        var position = cursors.Read(cursor, "listReports", organizationId, "");
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var take = size + 1;
        var query = position is null
            ? scope.Db.Reports.FromSqlInterpolated($"""
                select * from report where organization_id = {organizationId}
                order by period_start desc, id desc limit {take}
                """)
            : scope.Db.Reports.FromSqlInterpolated($"""
                select * from report where organization_id = {organizationId}
                  and (period_start, id) < ({DateTimeOffset.Parse(position[0], CultureInfo.InvariantCulture).ToUniversalTime()},
                                            {Guid.Parse(position[1])})
                order by period_start desc, id desc limit {take}
                """);
        var rows = await query.AsNoTracking().ToListAsync(ct);
        string? next = null;
        if (rows.Count > size)
        {
            rows.RemoveAt(size);
            next = cursors.Create("listReports", organizationId, "",
                [rows[^1].PeriodStart.ToString("O", CultureInfo.InvariantCulture), rows[^1].Id.ToString()]);
        }
        var replacedBy = await ReplacedByAsync(scope, organizationId, rows, ct);
        return Results.Json(new Page<ReportDto>(rows.Select(r => ReportDto.From(r, replacedBy.TryGetValue(r.Id, out var replacement) ? replacement : null)).ToList(), next), ApiJson.Options);
    }

    /// <summary>For each row the next ready version of the same kind, period and language: the row itself never changes.</summary>
    private static async Task<IReadOnlyDictionary<Guid, Guid>> ReplacedByAsync(DbScope scope, Guid organizationId, IReadOnlyCollection<Report> rows, CancellationToken ct)
    {
        var periods = rows.Select(r => r.PeriodStart).Distinct().ToArray();
        var later = await scope.Db.Reports.AsNoTracking()
            .Where(r => r.OrganizationId == organizationId && r.Version > 1 && r.State == "ready" && periods.Contains(r.PeriodStart))
            .Select(r => new { r.Id, r.Kind, r.PeriodStart, r.Language, r.Version }).ToListAsync(ct);
        var result = new Dictionary<Guid, Guid>();
        foreach (var row in rows)
        {
            var next = later.Where(l => l.Kind == row.Kind && l.PeriodStart == row.PeriodStart && l.Language == row.Language && l.Version > row.Version)
                .OrderBy(l => l.Version).FirstOrDefault();
            if (next is not null) result[row.Id] = next.Id;
        }
        return result;
    }

    /// <summary>The bounds of a completed period of the kind in the time zone of the customer (422 validation_failed otherwise).</summary>
    internal static void RequirePeriod(Organization organization, string kind, DateTimeOffset start, DateTimeOffset end, DateTimeOffset now)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById(organization.Timezone);
        if (!(kind == "monthly" ? ReportPeriod.IsMonth(zone, start, end, out _) : ReportPeriod.IsWeek(zone, start, end, out _)))
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed,
                "periodStart and periodEnd must bound one " + kind + " period in " + organization.Timezone);
        }
        if (end > now)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "only a completed period can be reported");
        }
    }

    private static async Task<IResult> Create(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var body = (await bodies.ReadAsync<ReportCreateBody>(http, "ReportCreate")).Value;
        // The locks hold here for whoever calls the API, not only in the portal.
        if (body.Composition is { } composition) ReportBlocks.Validate(body.Kind, composition);
        var now = clock.GetUtcNow();
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: true, ct);
        OrganizationEndpoints.RequireActive(organization);
        var start = body.PeriodStart.ToUniversalTime();
        var end = body.PeriodEnd.ToUniversalTime();
        RequirePeriod(organization, body.Kind, start, end, now);
        var report = await ReportRequests.QueueAsync(scope, organization, start, end, actor.EntraUserId, now, ct, body.Kind,
            body.Composition, body.ReplacesReportId);
        // Audit details are a closed contract (AuditEvent): report.create carries none.
        AuditLog.Staff(scope, actor, "report.create", "report", report.Id.ToString(), http.TraceIdentifier);
        await scope.Db.SaveChangesAsync(ct);
        await scope.CommitAsync(ct);
        return Results.Json(ReportDto.From(report), ApiJson.Options, statusCode: StatusCodes.Status202Accepted);
    }

    private static Task Download(Guid organizationId, Guid reportId, string? format, HttpContext http,
        DbScopes scopes, ReportService reports, CancellationToken ct) =>
        Deliver(organizationId, reportId, format, false, http, scopes, reports, ct);

    private static Task Print(Guid organizationId, Guid reportId, HttpContext http,
        DbScopes scopes, ReportService reports, CancellationToken ct) =>
        Deliver(organizationId, reportId, "html", true, http, scopes, reports, ct);

    private static async Task Deliver(Guid organizationId, Guid reportId, string? format, bool printing, HttpContext http,
        DbScopes scopes, ReportService reports, CancellationToken ct)
    {
        var csv = format switch
        {
            null or "html" => false,
            "csv" => true,
            _ => throw new ApiProblemException(ProblemCodes.ValidationFailed, "format must be html or csv")
        };
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        var report = await scope.Db.Reports.AsNoTracking()
            .SingleOrDefaultAsync(r => r.OrganizationId == organizationId && r.Id == reportId, ct)
            ?? throw new ApiProblemException(ProblemCodes.NotFound);
        if (report.State != "ready")
        {
            throw new ApiProblemException(ProblemCodes.ResourceNotReady, "report is " + report.State);
        }
        var content = csv ? ReportService.CsvContent(report) : await reports.ContentAsync(report, ct);
        // Every read of a report is audited before the file leaves the service (04 «Аудит»).
        AuditLog.Staff(scope, actor, "report.download", "report", report.Id.ToString(), http.TraceIdentifier);
        await scope.Db.SaveChangesAsync(ct);
        await scope.CommitAsync(ct);
        await WriteAsync(http, content, csv ? ReportService.CsvContentType : ReportService.ContentType, printing,
            printing ? $"report-{report.Id}.html" : ReportService.DownloadName(report, organization.Name, csv ? "csv" : "html"), ct);
    }

    /// <summary>Writes a report document with the headers of printReport (inline) or downloadReport (attachment).</summary>
    internal static async Task WriteAsync(HttpContext http, byte[] content, string contentType, bool inline, string fileName, CancellationToken ct)
    {
        var headers = http.Response.Headers;
        headers.ContentType = contentType;
        headers.ContentDisposition = $"{(inline ? "inline" : "attachment")}; filename=\"{fileName}\"";
        headers.XContentTypeOptions = "nosniff";
        headers.ContentSecurityPolicy = inline ? PrintContentSecurityPolicy : ContentSecurityPolicy;
        if (inline)
        {
            headers.XFrameOptions = "SAMEORIGIN";
            headers["Referrer-Policy"] = "no-referrer";
        }
        headers.CacheControl = "private, no-store";
        http.Response.ContentLength = content.Length;
        await http.Response.Body.WriteAsync(content, ct);
    }
}
