using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// Generation of a queued report (job report_generate): immutable snapshot, HTML in the report language, file under the
/// organization prefix. A ready report is never rebuilt (external review F09); a lost file is rendered again from the
/// snapshot (06 «Восстановление»).
/// </summary>
public sealed class ReportService(DbScopes scopes, IFileStore files, TimeProvider clock, ILogger<ReportService> logger,
    IConfiguration configuration)
    : IJobHandler
{
    public const string ContentType = "text/html; charset=utf-8";
    public const string CsvContentType = "text/csv; charset=utf-8";

    public string Type => "report_generate";

    /// <summary>
    /// The file of a report: organization prefix, ISO week and report id. The week in the name lets the restore tell
    /// which week a file without a database row belongs to (06 «Резервное копирование и восстановление», step 5).
    /// </summary>
    public static string FileKey(Guid organizationId, string periodKey, Guid reportId) =>
        $"{organizationId}/{periodKey}/{reportId}.html";

    /// <summary>The ISO week key of a report in its own time zone.</summary>
    /// <summary>The name of a downloaded file: kind, customer, period and version, in ASCII only (05 «Выдача файлов»). «monthly-treverk-as-2026-10-v2.html».</summary>
    public static string DownloadName(Report report, string customer, string extension) =>
        string.Join('-', new[] { report.Kind, Slug(customer), PeriodKey(report), "v" + report.Version }.Where(part => part.Length > 0)) + "." + extension;

    /// <summary>A customer's name as lower-case ASCII letters, digits and single hyphens, at most 40 characters; empty when nothing of it is left.</summary>
    internal static string Slug(string text)
    {
        var slug = new StringBuilder();
        foreach (var c in text.ToLowerInvariant().Replace("æ", "ae", StringComparison.Ordinal).Replace("ø", "o", StringComparison.Ordinal).Normalize(NormalizationForm.FormD))
        {
            if (c is (>= 'a' and <= 'z') or (>= '0' and <= '9')) slug.Append(c);
            else if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark && slug.Length > 0 && slug[^1] != '-') slug.Append('-');
        }
        var name = slug.ToString().TrimEnd('-');
        return name.Length <= 40 ? name : name[..40].TrimEnd('-');
    }

    public static string PeriodKey(Report report)
    {
        if (report.Kind == "monthly")
        {
            var local = ReportPeriod.MonthOf(TimeZoneInfo.FindSystemTimeZoneById(report.Timezone), report.PeriodStart);
            return ReportPeriod.MonthKey(local.Year, local.Month);
        }
        var (year, week) = ReportPeriod.WeekOf(TimeZoneInfo.FindSystemTimeZoneById(report.Timezone), report.PeriodStart);
        return ReportPeriod.Key(year, week);
    }

    /// <summary>Organization and week of a report file key; false for keys of another shape.</summary>
    public static bool TryParseFileKey(string key, out Guid organizationId, out string periodKey)
    {
        organizationId = Guid.Empty;
        periodKey = "";
        var parts = key.Split('/');
        if (parts.Length != 3 || !Guid.TryParse(parts[0], out organizationId)
            || !(ReportPeriod.TryParseKey(parts[1], out _, out _) || ReportPeriod.TryParseMonthKey(parts[1], out _, out _))
            || !parts[2].EndsWith(".html", StringComparison.Ordinal) || !Guid.TryParse(parts[2][..^5], out _))
        {
            return false;
        }
        periodKey = parts[1];
        return true;
    }

    /// <summary>Keys of every report file the database knows; only for components with the read-all scope.</summary>
    public static async Task<IReadOnlySet<string>> KnownFileKeysAsync(DbScope all, CancellationToken ct) =>
        (await all.Db.Reports.AsNoTracking().Where(r => r.BlobKey != null).Select(r => r.BlobKey!).ToListAsync(ct))
        .ToHashSet(StringComparer.Ordinal);

    /// <summary>Removes the report rows of the scope's organization (its deletion; the files go with its prefix).</summary>
    public static Task DeleteOrganizationDataAsync(DbScope scope, CancellationToken ct) =>
        OrganizationRows.DeleteAsync(scope, ["report"], ct);

    /// <summary>The report rows for the organization export.</summary>
    public static Task ExportAsync(DbScope scope, TableRowsWriter write, CancellationToken ct) =>
        OrganizationRows.ExportAsync(scope, [("report", "period_start, id")], write, ct);

    /// <summary>Ready reports of the scope's organization by period, for the files of the organization export.</summary>
    public static async Task<IReadOnlyList<Report>> ReadyAsync(DbScope scope, CancellationToken ct)
    {
        var organizationId = scope.OrganizationId!.Value;
        return await scope.Db.Reports.AsNoTracking()
            .Where(r => r.OrganizationId == organizationId && r.State == "ready").OrderBy(r => r.PeriodStart).ToListAsync(ct);
    }

    /// <summary>
    /// Reports older than 12 months (04 «Сроки хранения»): their files are deleted now, their rows with the caller's
    /// SaveChanges.
    /// </summary>
    public static async Task PurgeAsync(DbScope scope, IFileStore files, RetentionCuts cuts, CancellationToken ct)
    {
        var organizationId = scope.OrganizationId!.Value;
        var old = await scope.Db.Reports.Where(r => r.OrganizationId == organizationId && r.CreatedAt < cuts.History).ToListAsync(ct);
        foreach (var report in old.Where(r => r.BlobKey is not null))
        {
            await files.DeleteAsync(FileContainers.Reports, report.BlobKey!, ct);
        }
        scope.Db.Reports.RemoveRange(old);
    }

    public async Task ExecuteAsync(JobLease lease, CancellationToken ct)
    {
        var organizationId = lease.OrganizationId ?? throw new InvalidOperationException("report_generate needs an organization");
        var reportId = Guid.Parse(lease.InputId!);
        try
        {
            await GenerateAsync(lease, organizationId, reportId, ct);
        }
        catch (Exception error) when (error is not (JobLeaseLostException or OperationCanceledException) && lease.IsLastAttempt)
        {
            logger.LogError(error, "Report {ReportId} failed with generation_error", reportId);
            await using var scope = await scopes.OrganizationAsync(organizationId, ct);
            if (!await lease.HoldAsync(scope, ct))
            {
                throw new JobLeaseLostException();
            }
            var failed = await scope.Db.Reports.Where(r => r.OrganizationId == organizationId && r.Id == reportId && r.State == "queued")
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.State, "failed").SetProperty(r => r.FailureCode, "generation_error"), ct);
            if (failed > 0)
            {
                AuditLog.System(scope, "report.failed", "report", reportId.ToString(), "job:" + lease.JobId);
                await scope.Db.SaveChangesAsync(ct);
            }
            await lease.CompleteAsync(scope, ct);
            await scope.CommitAsync(ct);
        }
    }

    private async Task GenerateAsync(JobLease lease, Guid organizationId, Guid reportId, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        if (!await lease.HoldAsync(scope, ct))
        {
            throw new JobLeaseLostException();
        }
        var report = await scope.Db.Reports
            .FromSqlInterpolated($"select * from report where organization_id = {organizationId} and id = {reportId} for update")
            .SingleOrDefaultAsync(ct);
        var organization = await OrganizationLifecycle.FindAsync(scope, forUpdate: false, ct);
        // Only active organizations run report jobs (05 «Жизненный цикл организации»); the report stays queued.
        if (report is not { State: "queued" } || organization is not { Status: "active" })
        {
            await lease.CompleteAsync(scope, ct);
            await scope.CommitAsync(ct);
            return;
        }
        var requested = report.Composition is null ? null : JsonSerializer.Deserialize<ReportComposition>(report.Composition, ApiJson.Options);
        var snapshot = await ReportBuilder.CompleteAsync(scope, organization, report, clock.GetUtcNow(), Contact(configuration), requested, ct);
        var missing = ReportHtml.MissingTranslations(snapshot);
        string? html = null;
        if (missing.Count == 0)
        {
            try { html = ReportHtml.Render(snapshot); }
            catch (MonthlyReportTranslationException error) { missing = [error.Key]; }
        }
        if (missing.Count > 0)
        {
            // No fallback language (05): the report fails and raises an alert.
            logger.LogError("Report {ReportId} failed with translation_missing: no {Language} text for {Checks}",
                report.Id, report.Language, string.Join(", ", missing));
            report.State = "failed";
            report.FailureCode = "translation_missing";
            AuditLog.System(scope, "report.failed", "report", report.Id.ToString(), "job:" + lease.JobId);
        }
        else
        {
            var key = FileKey(organizationId, PeriodKey(report), report.Id);
            await files.PutAsync(FileContainers.Reports, key, Encoding.UTF8.GetBytes(html!), ContentType, ct);
            report.State = "ready";
            report.FailureCode = null;
            report.BlobKey = key;
            report.Snapshot = JsonSerializer.Serialize(snapshot, ApiJson.Options);
            // What was actually printed, with the blocks the locks returned; the composition stays with the snapshot from here on.
            report.Composition = JsonSerializer.Serialize(snapshot.Composition, ApiJson.Options);
            // Written in the same UPDATE as ready: the row is immutable afterwards (05 «Отчёт и покрытие»).
            report.Summary = JsonSerializer.Serialize(ReportSummary.From(snapshot), ApiJson.Options);
            report.PolicyVersions = [.. snapshot.PolicyVersions];
        }
        await scope.Db.SaveChangesAsync(ct);
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }

    /// <summary>The shared contact line of Reports:Contact; an empty setting invents no contact.</summary>
    public static ReportContact Contact(IConfiguration configuration)
    {
        var contact = configuration.GetSection("Reports:Contact");
        return new(contact["Name"], contact["Phone"], contact["Email"]);
    }

    /// <summary>The HTML of a ready report; a missing file is rendered again from the stored snapshot.</summary>
    public async Task<byte[]> ContentAsync(Report report, CancellationToken ct)
    {
        var key = report.BlobKey ?? FileKey(report.OrganizationId, PeriodKey(report), report.Id);
        if (await files.GetAsync(FileContainers.Reports, key, ct) is { } content)
        {
            return content;
        }
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!;
        logger.LogWarning("Report {ReportId} file was missing; rendered again from the snapshot", report.Id);
        content = Encoding.UTF8.GetBytes(ReportHtml.Render(snapshot));
        await files.PutAsync(FileContainers.Reports, key, content, ContentType, ct);
        return content;
    }

    /// <summary>The CSV table of a ready report; rendered from the stored snapshot, no second file to keep.</summary>
    public static byte[] CsvContent(Report report) =>
        ReportCsv.Render(JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, ApiJson.Options)!);
}

/// <summary>
/// weekly_report: the report of a completed week for an active organization, Monday 06:00 local time (02). Creates the
/// report row and queues report_generate; an existing report for the week and language is left as it is.
/// </summary>
public sealed class WeeklyReportJob(DbScopes scopes, TimeProvider clock) : IJobHandler
{
    public string Type => "weekly_report";

    public async Task ExecuteAsync(JobLease lease, CancellationToken ct)
    {
        var organizationId = lease.OrganizationId ?? throw new InvalidOperationException("weekly_report needs an organization");
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        if (!await lease.HoldAsync(scope, ct))
        {
            throw new JobLeaseLostException();
        }
        var organization = await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct);
        var now = clock.GetUtcNow();
        if (organization is { Status: "active" } && ReportPeriod.TryParseKey(lease.PeriodKey, out var year, out var week))
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(organization.Timezone);
            var (start, end) = ReportPeriod.Week(zone, year, week);
            if (end <= now && end > organization.CreatedAt)
            {
                // The standard composition for every customer (owner decision 2026-12-01): a template chosen earlier no longer applies.
                // A repeat of the job never adds a version.
                await ReportRequests.QueueAsync(scope, organization, start, end, null, now, ct);
            }
        }
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }
}

/// <summary>
/// monthly_report: the report of a completed calendar month for an active organization, the 1st at 06:00 local time (02).
/// Made automatically with the built-in composition, no person in the loop; an existing report for the month and language
/// is left as it is, so a month a person already made is not made again.
/// </summary>
public sealed class MonthlyReportJob(DbScopes scopes, TimeProvider clock) : IJobHandler
{
    public string Type => "monthly_report";

    public async Task ExecuteAsync(JobLease lease, CancellationToken ct)
    {
        var organizationId = lease.OrganizationId ?? throw new InvalidOperationException("monthly_report needs an organization");
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        if (!await lease.HoldAsync(scope, ct))
        {
            throw new JobLeaseLostException();
        }
        var organization = await OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct);
        var now = clock.GetUtcNow();
        if (organization is { Status: "active" } && ReportPeriod.TryParseMonthKey(lease.PeriodKey, out var year, out var month))
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(organization.Timezone);
            var (start, end) = ReportPeriod.Month(zone, year, month);
            if (end <= now && end > organization.CreatedAt)
            {
                await ReportRequests.QueueAsync(scope, organization, start, end, null, now, ct, kind: "monthly");
            }
        }
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }
}

/// <summary>
/// One report per kind, period and language (05 «API портала»): a repeat returns the latest version, a failed one is queued again, a
/// ready one is never touched. A correction asked for by a person is the next version of the same period.
/// </summary>
public static class ReportRequests
{
    public static async Task<Report> QueueAsync(DbScope scope, Organization organization, DateTimeOffset start,
        DateTimeOffset end, Guid? requestedBy, DateTimeOffset now, CancellationToken ct, string kind = "weekly",
        ReportComposition? composition = null, Guid? replaces = null)
    {
        var json = composition is null ? null : JsonSerializer.Serialize(composition, ApiJson.Options);
        Report? report;
        if (replaces is { } target)
        {
            if (requestedBy is null) throw new InvalidOperationException("only a person can correct a report");
            report = await CorrectionAsync(scope, organization, start, end, requestedBy.Value, now, kind, target, json, ct);
        }
        else
        {
            report = await scope.Db.Reports.Where(r => r.OrganizationId == organization.Id && r.Kind == kind && r.PeriodStart == start
                    && r.Language == organization.ReportLanguage)
                .OrderByDescending(r => r.Version).FirstOrDefaultAsync(ct);
            if (report is null)
            {
                report = NewReport(organization, kind, start, end, requestedBy, now, 1, null, json);
                scope.Db.Reports.Add(report);
                await scope.Db.SaveChangesAsync(ct);
            }
        }
        if (report.State == "failed")
        {
            report.State = "queued";
            report.FailureCode = null;
            report.Composition = json ?? report.Composition;
            await scope.Db.SaveChangesAsync(ct);
        }
        if (report.State == "queued")
        {
            await JobQueue.RequeueAsync(scope, "report_generate", organization.Id, report.Id.ToString(), now, ct);
        }
        return report;
    }

    /// <summary>A correction names the ready report it replaces; its repeat returns the version already asked for.</summary>
    private static async Task<Report> CorrectionAsync(DbScope scope, Organization organization, DateTimeOffset start, DateTimeOffset end,
        Guid requestedBy, DateTimeOffset now, string kind, Guid replaces, string? composition, CancellationToken ct)
    {
        var target = await scope.Db.Reports.SingleOrDefaultAsync(r => r.OrganizationId == organization.Id && r.Id == replaces, ct)
            ?? throw new ApiProblemException(ProblemCodes.ValidationFailed, "replacesReportId is not a report of this customer");
        if (target.Kind != kind || target.PeriodStart != start || target.PeriodEnd != end || target.Language != organization.ReportLanguage)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "a correction keeps the kind, period and language of the report");
        if (target.State != "ready") throw new ApiProblemException(ProblemCodes.ResourceNotReady, "only a ready report can be corrected");
        var report = await scope.Db.Reports.Where(r => r.OrganizationId == organization.Id && r.ReplacesReportId == replaces)
            .OrderByDescending(r => r.Version).FirstOrDefaultAsync(ct);
        if (report is not null) return report;
        var last = await scope.Db.Reports.Where(r => r.OrganizationId == organization.Id && r.Kind == kind && r.PeriodStart == start
            && r.Language == target.Language).MaxAsync(r => r.Version, ct);
        report = NewReport(organization, kind, start, end, requestedBy, now, last + 1, replaces, composition);
        scope.Db.Reports.Add(report);
        await scope.Db.SaveChangesAsync(ct);
        return report;
    }

    private static Report NewReport(Organization organization, string kind, DateTimeOffset start, DateTimeOffset end, Guid? requestedBy,
        DateTimeOffset now, int version, Guid? replaces, string? composition) => new()
    {
        OrganizationId = organization.Id, Id = Guid.CreateVersion7(), Kind = kind, PeriodStart = start, PeriodEnd = end,
        Timezone = organization.Timezone, Language = organization.ReportLanguage, Format = "html", State = "queued",
        CreatedAt = now, CreatedBy = requestedBy, Version = version, ReplacesReportId = replaces, Composition = composition,
    };
}
