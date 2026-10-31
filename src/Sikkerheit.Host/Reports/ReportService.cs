using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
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
        var snapshot = await ReportBuilder.BuildAsync(scope, organization, report, clock.GetUtcNow(), ct);
        if (report.Kind == "monthly")
        {
            var contact = configuration.GetSection("Reports:Contact");
            snapshot = snapshot with { Monthly = await MonthlyReport.BuildAsync(scope, organization, snapshot,
                new(contact["Name"], contact["Phone"], contact["Email"]), ct) };
        }
        var missing = ReportHtml.MissingTranslations(snapshot);
        string? html = null;
        if (missing.Count == 0)
        {
            try { html = ReportHtml.Render(snapshot); }
            catch (MonthlyReportTranslationException error) { missing = [error.Key]; }
        }
        if (missing.Count > 0)
        {
            // No fallback language (05): the report fails, raises an alert and appears in the Teams digest.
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
            // Written in the same UPDATE as ready: the row is immutable afterwards (05 «Отчёт и покрытие»).
            report.Summary = JsonSerializer.Serialize(ReportSummary.From(snapshot), ApiJson.Options);
            report.PolicyVersions = [.. snapshot.PolicyVersions];
        }
        await scope.Db.SaveChangesAsync(ct);
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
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
                await ReportRequests.QueueAsync(scope, organization, start, end, null, now, ct);
            }
        }
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }
}

/// <summary>One report per week and language (05 «API портала»): a repeat returns the existing one, a failed one is queued again.</summary>
public static class ReportRequests
{
    public static async Task<Report> QueueAsync(DbScope scope, Organization organization, DateTimeOffset start,
        DateTimeOffset end, Guid? requestedBy, DateTimeOffset now, CancellationToken ct, string kind = "weekly")
    {
        var report = await scope.Db.Reports.SingleOrDefaultAsync(r => r.OrganizationId == organization.Id
            && r.Kind == kind && r.PeriodStart == start && r.Language == organization.ReportLanguage, ct);
        if (report is null)
        {
            report = new Report
            {
                OrganizationId = organization.Id, Id = Guid.CreateVersion7(), Kind = kind, PeriodStart = start, PeriodEnd = end,
                Timezone = organization.Timezone, Language = organization.ReportLanguage, Format = "html", State = "queued",
                CreatedAt = now, CreatedBy = requestedBy,
            };
            scope.Db.Reports.Add(report);
            await scope.Db.SaveChangesAsync(ct);
        }
        else if (report.State == "failed")
        {
            report.State = "queued";
            report.FailureCode = null;
            await scope.Db.SaveChangesAsync(ct);
        }
        if (report.State == "queued")
        {
            await JobQueue.RequeueAsync(scope, "report_generate", organization.Id, report.Id.ToString(), now, ct);
        }
        return report;
    }
}
