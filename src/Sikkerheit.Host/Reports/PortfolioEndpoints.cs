using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

public sealed record FindingWeekDto(string Week, bool Complete, int Opened, int Verified, int OpenedOther, int ClosedOther);

public sealed record FindingWeeklySummaryDto(DateTimeOffset GeneratedAt, IReadOnlyList<FindingWeekDto> Weeks);

public sealed record OrganizationWeekReportsDto(OrganizationDto Organization, DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd,
    IReadOnlyList<ReportDto> Reports);

/// <summary>
/// getFindingWeeklySummary and listReportsAcrossOrganizations (05 «Сводка недель по всем клиентам»): the weeks or months of
/// active customers, each in its own time zone with the boundaries of its weekly or monthly report. Both read in the read-all scope of the
/// closed list (02 «Разделение клиентов»).
/// </summary>
public static class PortfolioEndpoints
{
    public const int MaxWeeks = 26;
    public const int DefaultWeeks = 8;

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/findings/weekly-summary", WeeklySummary).RequireStaff(StaffRoles.All);
        app.MapGet("/api/v1/findings/verified", VerifiedWeek).RequireStaff(StaffRoles.All);
        app.MapGet("/api/v1/reports", WeekReports).RequireStaff(StaffRoles.All);
    }

    private static async Task<IResult> WeeklySummary(DbScopes scopes, TimeProvider clock, string? weeks, CancellationToken ct)
    {
        var count = WeekCount(weeks);
        var now = clock.GetUtcNow();
        await using var all = await scopes.ReadAllAsync(ct);
        var zones = await ActiveZonesAsync(all, ct);
        var keys = new List<(int Year, int Week)> { Latest(zones.Values, now) };
        while (keys.Count < count)
        {
            keys.Insert(0, ReportPeriod.Previous(keys[0].Year, keys[0].Week));
        }
        var windows = zones.SelectMany(customer => keys.Select(key =>
        {
            var (start, end) = ReportPeriod.Week(customer.Value, key.Year, key.Week);
            return new OrganizationWeek(customer.Key, ReportPeriod.Key(key.Year, key.Week), start, end);
        })).ToList();
        var counts = await FindingHistory.WeeklyEventCountsAsync(all, windows, ct);
        var result = keys.Select(key =>
        {
            var name = ReportPeriod.Key(key.Year, key.Week);
            int Sum(string kind) => counts.Where(c => c.Week == name && ReportEventClass.Of(c.EventType, c.Cause) == kind)
                .Sum(c => c.Count);
            // Without customers the weeks are those of UTC.
            var complete = zones.Count == 0
                ? ReportPeriod.Week(TimeZoneInfo.Utc, key.Year, key.Week).End <= now
                : windows.Where(w => w.Week == name).All(w => w.End <= now);
            return new FindingWeekDto(name, complete, Sum(ReportEventClass.Opened), Sum(ReportEventClass.Verified),
                Sum(ReportEventClass.OpenedOther), Sum(ReportEventClass.ClosedOther));
        }).ToList();
        return Results.Json(new FindingWeeklySummaryDto(now, result), ApiJson.Options);
    }

    private static async Task<IResult> VerifiedWeek(DbScopes scopes, Cursors cursors, TimeProvider clock, string? week,
        string? cursor, string? limit, CancellationToken ct)
    {
        const string operation = "listVerifiedFindingEvents";
        if (!ReportPeriod.TryParseKey(week, out var year, out var number))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "week must be an existing ISO week YYYY-Www");
        var key = ReportPeriod.Key(year, number);
        var size = OrganizationEndpoints.Limit(limit);
        var position = cursors.Read(cursor, operation, null, key);
        await using var all = await scopes.ReadAllAsync(ct);
        var zones = await ActiveZonesAsync(all, ct);
        if ((year, number).CompareTo(Latest(zones.Values, clock.GetUtcNow())) > 0)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "week is after the current week");
        var windows = zones.Select(customer =>
        {
            var (start, end) = ReportPeriod.Week(customer.Value, year, number);
            return new OrganizationWeek(customer.Key, key, start, end);
        }).ToList();
        var items = await FindingHistory.VerifiedEventsAsync(all, windows,
            position is null ? null : DateTimeOffset.Parse(position[0], CultureInfo.InvariantCulture),
            position is null ? Guid.Empty : Guid.Parse(position[1]), position is null ? Guid.Empty : Guid.Parse(position[2]), size + 1, ct);
        string? next = null;
        if (items.Count > size)
        {
            items.RemoveAt(size);
            next = cursors.Create(operation, null, key, [items[^1].OccurredAt.ToString("O", CultureInfo.InvariantCulture), items[^1].Id.ToString(), items[^1].OrganizationId.ToString()]);
        }
        return Results.Json(new Page<VerifiedFindingEvent>(items, next), ApiJson.Options);
    }

    private static async Task<IResult> WeekReports(DbScopes scopes, Cursors cursors, TimeProvider clock, string? week,
        string? month, string? cursor, string? limit, CancellationToken ct)
    {
        var size = OrganizationEndpoints.Limit(limit);
        // Exactly one period (05 «Сводка недель по всем клиентам», INV-252, INV-354): an ISO week or a calendar month.
        var monthly = month is not null;
        if (monthly == (week is not null))
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "give exactly one of week and month");
        }
        int year, number;
        if (monthly ? !ReportPeriod.TryParseMonthKey(month, out year, out number) : !ReportPeriod.TryParseKey(week, out year, out number))
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed,
                monthly ? "month must be a month YYYY-MM" : "week must be an existing ISO week YYYY-Www");
        }
        var key = monthly ? ReportPeriod.MonthKey(year, number) : ReportPeriod.Key(year, number);
        var position = cursors.Read(cursor, "listReportsAcrossOrganizations", null, key);
        var now = clock.GetUtcNow();
        await using var all = await scopes.ReadAllAsync(ct);
        var zones = (await ActiveZonesAsync(all, ct)).Values;
        if ((year, number).CompareTo(monthly ? LatestMonth(zones, now) : Latest(zones, now)) > 0)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, monthly ? "month is after the current month" : "week is after the current week");
        }
        var page = (await OrganizationDirectory.ActivePageAsync(all, position?[0],
            position is null ? null : Guid.Parse(position[1]), size + 1, ct)).ToList();
        string? next = null;
        if (page.Count > size)
        {
            page.RemoveAt(size);
            next = cursors.Create("listReportsAcrossOrganizations", null, key, [page[^1].Name, page[^1].Id.ToString()]);
        }
        var bounds = page.ToDictionary(o => o.Id, o =>
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(o.Timezone);
            return monthly ? ReportPeriod.Month(zone, year, number) : ReportPeriod.Week(zone, year, number);
        });
        var reports = await PeriodReportsAsync(all, bounds, monthly ? "monthly" : "weekly", key, ct);
        var items = page.Select(o => new OrganizationWeekReportsDto(o, bounds[o.Id].Start, bounds[o.Id].End,
            reports.Where(r => r.OrganizationId == o.Id).Select(r => ReportDto.From(r)).ToList())).ToList();
        return Results.Json(new Page<OrganizationWeekReportsDto>(items, next), ApiJson.Options);
    }

    /// <summary>
    /// The reports of one period and kind of the given organizations, newest first, one per language. A report belongs to the
    /// period by its own time zone, so a customer that changed its time zone keeps its reports. The snapshot is not read.
    /// </summary>
    private static async Task<IReadOnlyList<Report>> PeriodReportsAsync(DbScope all,
        IReadOnlyDictionary<Guid, (DateTimeOffset Start, DateTimeOffset End)> bounds, string kind, string key, CancellationToken ct)
    {
        if (bounds.Count == 0)
        {
            return [];
        }
        var ids = bounds.Keys.ToArray();
        // The start of one week or month lies within 26 hours in any two time zones.
        var from = bounds.Values.Min(b => b.Start) - TimeSpan.FromDays(2);
        var to = bounds.Values.Max(b => b.Start) + TimeSpan.FromDays(2);
        var rows = await all.Db.Reports.AsNoTracking()
            .Where(r => r.Kind == kind && ids.Contains(r.OrganizationId) && r.PeriodStart >= from && r.PeriodStart <= to)
            .Select(r => new Report
            {
                OrganizationId = r.OrganizationId, Id = r.Id, PeriodStart = r.PeriodStart, PeriodEnd = r.PeriodEnd,
                Timezone = r.Timezone, Language = r.Language, Format = r.Format, State = r.State, FailureCode = r.FailureCode,
                Summary = r.Summary, CreatedAt = r.CreatedAt, CreatedBy = r.CreatedBy, Version = r.Version,
                ReplacesReportId = r.ReplacesReportId, Composition = r.Composition, Kind = r.Kind,
            })
            .ToListAsync(ct);
        // One report per language: the newest ready version, or the newest of any state while none is ready yet.
        return rows.Where(r => ReportService.PeriodKey(r) == key)
            .GroupBy(r => (r.OrganizationId, r.Language))
            .Select(g => g.OrderByDescending(r => r.State == "ready").ThenByDescending(r => r.Version).First())
            .OrderByDescending(r => r.CreatedAt).ThenByDescending(r => r.Id)
            .ToList();
    }

    /// <summary>The time zones of the active customers.</summary>
    private static async Task<IReadOnlyDictionary<Guid, TimeZoneInfo>> ActiveZonesAsync(DbScope all, CancellationToken ct) =>
        (await OrganizationDirectory.ListAsync(all, ct)).Where(o => o.Status == "active")
        .ToDictionary(o => o.Id, o => TimeZoneInfo.FindSystemTimeZoneById(o.Timezone));

    /// <summary>The latest current ISO week among the time zones; UTC without any.</summary>
    private static (int Year, int Week) Latest(IEnumerable<TimeZoneInfo> zones, DateTimeOffset now) =>
        zones.Select(zone => ReportPeriod.WeekOf(zone, now)).DefaultIfEmpty(ReportPeriod.WeekOf(TimeZoneInfo.Utc, now)).Max();

    /// <summary>The latest current month among the time zones; UTC without any.</summary>
    private static (int Year, int Month) LatestMonth(IEnumerable<TimeZoneInfo> zones, DateTimeOffset now) =>
        zones.Select(zone => ReportPeriod.MonthOf(zone, now)).DefaultIfEmpty(ReportPeriod.MonthOf(TimeZoneInfo.Utc, now)).Max();

    private static int WeekCount(string? value)
    {
        if (value is null)
        {
            return DefaultWeeks;
        }
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var weeks) || weeks is < 1 or > MaxWeeks)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, $"weeks must be an integer 1..{MaxWeeks}");
        }
        return weeks;
    }
}
