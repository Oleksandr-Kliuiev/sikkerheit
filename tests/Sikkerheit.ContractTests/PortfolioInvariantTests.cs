using System.Net;
using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>
/// The weekly summary and the reports of a week across customers (05 «Сводка недель по всем клиентам»): each test sends
/// the negative example over HTTP and checks the answer against the contract.
/// </summary>
[Enforcement("portal_api")]
public sealed class PortfolioInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private ContractHost _host = null!;

    private sealed record Week(string Key, bool Complete, int Opened, int Verified, int OpenedOther, int ClosedOther);

    public async ValueTask InitializeAsync()
    {
        _host = await ContractHost.StartAsync(postgres);
        // Wednesday of 2026-W43 in Oslo.
        await _host.MoveToAsync(2026, 10, 21, 9);
    }

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private static CancellationToken Ct => ContractHost.Ct;

    private async Task<Guid> OrganizationAsync(string name, string timezone)
    {
        var created = await _host.Admin.PostAsync("/api/v1/organizations", new { name, timezone, reportLanguage = "nb" }, "Organization");
        Assert.Equal(HttpStatusCode.Created, created.Status);
        return Guid.Parse(created.Body.GetProperty("id").GetString()!);
    }

    /// <summary>A finding opened long before and one state event of it at the moment.</summary>
    private async Task<Guid> EventAsync(Guid org, string eventType, string cause, DateTimeOffset at, Guid? findingId = null)
    {
        var finding = findingId ?? await _host.InsertFindingAsync(org, openedAt: at.AddDays(-30));
        await using var scope = await _host.Scopes.OrganizationAsync(org, Ct);
        scope.Db.FindingEvents.Add(new FindingEvent
        {
            OrganizationId = org, FindingId = finding, Id = Guid.CreateVersion7(), EventType = eventType, Cause = cause,
            ActorId = cause == "manual_action" ? Guid.NewGuid() : null, OccurredAt = at,
        });
        await scope.CommitAsync(Ct);
        return finding;
    }

    private async Task<List<Week>> SummaryAsync(int weeks)
    {
        var answer = await _host.Admin.GetAsync($"/api/v1/findings/weekly-summary?weeks={weeks}", "FindingWeeklySummary");
        Assert.Equal(HttpStatusCode.OK, answer.Status);
        return answer.Body.GetProperty("weeks").EnumerateArray().Select(w => new Week(w.GetProperty("week").GetString()!,
            w.GetProperty("complete").GetBoolean(), w.GetProperty("opened").GetInt32(), w.GetProperty("verified").GetInt32(),
            w.GetProperty("openedOther").GetInt32(), w.GetProperty("closedOther").GetInt32())).ToList();
    }

    private async Task<List<JsonElement>> WeekRowsAsync(string week, StaffClient? client = null)
    {
        var answer = await (client ?? _host.Admin).GetAsync($"/api/v1/reports?week={week}", "OrganizationWeekReportsPage");
        Assert.Equal(HttpStatusCode.OK, answer.Status);
        return answer.Body.GetProperty("items").EnumerateArray().ToList();
    }

    [Fact]
    [Invariant("INV-248")]
    public async Task Inv248_a_week_of_the_summary_is_the_week_of_each_customer_and_the_sum_of_their_reports()
    {
        var oslo = await _host.OrganizationAsync("Fjord Regnskap AS");
        var york = await OrganizationAsync("Hudson Bygg AS", "America/New_York");
        // Monday 00:30 in Oslo is Sunday 18:30 in New York: one instant, 2026-W43 in Oslo and 2026-W42 in New York.
        var instant = DateTimeOffset.Parse("2026-10-18T22:30:00Z", System.Globalization.CultureInfo.InvariantCulture);
        await EventAsync(oslo, "opened", "source_change", instant);
        await EventAsync(york, "opened", "source_change", instant);
        await EventAsync(oslo, "resolved", "source_change", instant.AddDays(1));

        var weeks = await SummaryAsync(2);
        Assert.Equal([new Week("2026-W42", true, 1, 0, 0, 0), new Week("2026-W43", false, 1, 1, 0, 0)], weeks);

        // After both weeks ended in both zones: each week of the summary is the sum of the customers' weekly reports.
        await _host.MoveToAsync(2026, 10, 27, 9);
        foreach (var week in new[] { "2026-W42", "2026-W43" })
        {
            foreach (var row in await WeekRowsAsync(week))
            {
                var created = await _host.Admin.PostAsync($"/api/v1/organizations/{row.GetProperty("organization").GetProperty("id").GetString()}/reports",
                    new { periodStart = row.GetProperty("periodStart").GetString(), periodEnd = row.GetProperty("periodEnd").GetString(),
                          format = "html", kind = "weekly" }, "Report");
                Assert.Equal(HttpStatusCode.Accepted, created.Status);
            }
        }
        await _host.RunJobsAsync();
        var summary = await SummaryAsync(3);
        foreach (var week in new[] { "2026-W42", "2026-W43" })
        {
            var reports = (await WeekRowsAsync(week)).Select(row => Assert.Single(row.GetProperty("reports").EnumerateArray())).ToList();
            Assert.All(reports, r => Assert.Equal("ready", r.GetProperty("state").GetString()));
            var sums = (reports.Sum(r => r.GetProperty("summary").GetProperty("opened").GetInt32()),
                reports.Sum(r => r.GetProperty("summary").GetProperty("verified").GetInt32()));
            var line = summary.Single(w => w.Key == week);
            Assert.True(line.Complete);
            Assert.Equal(sums, (line.Opened, line.Verified));
        }
        Assert.Equal((1, 0), summary.Where(w => w.Key == "2026-W42").Select(w => (w.Opened, w.Verified)).Single());
        Assert.Equal((1, 1), summary.Where(w => w.Key == "2026-W43").Select(w => (w.Opened, w.Verified)).Single());
    }

    [Fact]
    public async Task Verified_week_details_use_summary_boundaries_and_page_the_events()
    {
        var oslo = await _host.OrganizationAsync("Fjord AS");
        var york = await OrganizationAsync("Hudson AS", "America/New_York");
        var start = new DateTimeOffset(2026, 10, 18, 22, 0, 0, TimeSpan.Zero);
        var reopened = await EventAsync(oslo, "resolved", "source_change", start);
        await EventAsync(york, "resolved", "source_change", start);
        await EventAsync(oslo, "resolved", "applicability_change", start.AddHours(2));
        await EventAsync(oslo, "reopened", "source_change", start.AddMinutes(20), reopened);
        await EventAsync(oslo, "resolved", "source_change", start.AddHours(1), reopened);
        var returned = await EventAsync(oslo, "resolved", "source_change", start.AddMinutes(4));
        await EventAsync(oslo, "reopened", "source_change", start.AddHours(2), returned);
        var stable = await EventAsync(oslo, "resolved", "source_change", start.AddMinutes(5));
        var weeks = await SummaryAsync(2);
        Assert.Equal(0, weeks.Single(w => w.Key == "2026-W43").Opened);
        Assert.Equal(2, weeks.Single(w => w.Key == "2026-W43").Verified);
        const string path = "/api/v1/findings/verified?week=2026-W43&limit=1";
        var first = await _host.Admin.GetAsync(path, "VerifiedFindingEventPage");
        var item = Assert.Single(first.Body.GetProperty("items").EnumerateArray());
        Assert.Equal(start.AddHours(1), item.GetProperty("occurredAt").GetDateTimeOffset());
        Assert.Equal(oslo, item.GetProperty("organizationId").GetGuid());
        Assert.Equal(reopened, item.GetProperty("findingId").GetGuid());
        var cursor = Uri.EscapeDataString(first.Body.GetProperty("nextCursor").GetString()!);
        var next = await _host.Admin.GetAsync(path + "&cursor=" + cursor, "VerifiedFindingEventPage");
        Assert.Equal(stable, Assert.Single(next.Body.GetProperty("items").EnumerateArray()).GetProperty("findingId").GetGuid());
        Assert.Equal(JsonValueKind.Null, next.Body.GetProperty("nextCursor").ValueKind);
        var previous = await _host.Admin.GetAsync("/api/v1/findings/verified?week=2026-W42", "VerifiedFindingEventPage");
        Assert.Equal(york, Assert.Single(previous.Body.GetProperty("items").EnumerateArray()).GetProperty("organizationId").GetGuid());
        var wrong = await _host.Admin.GetAsync("/api/v1/findings/verified?week=2026-W42&cursor=" + cursor, "VerifiedFindingEventPage");
        Assert.NotEqual(HttpStatusCode.OK, wrong.Status);
    }

    [Fact]
    [Invariant("INV-249")]
    public async Task Inv249_only_resolved_by_the_source_is_verified_every_other_closing_is_counted_apart()
    {
        var org = await _host.OrganizationAsync();
        // Tuesday of 2026-W43 in Oslo.
        var at = DateTimeOffset.Parse("2026-10-20T08:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        foreach (var (type, cause) in new[]
                 {
                     ("resolved", "source_change"), ("resolved", "applicability_change"), ("resolved", "rule_change"),
                     ("resolved", "policy_change"), ("policy_changed", "policy_change"), ("subject_retired", "source_change"),
                     ("subject_retired", "manual_action"), ("opened", "rule_change"), ("reopened", "policy_change"),
                     ("opened", "source_change"), ("reopened", "source_change"), ("quality_changed", "data_quality"),
                     ("workflow_changed", "manual_action"),
                 })
        {
            await EventAsync(org, type, cause, at);
        }
        Assert.Equal(new Week("2026-W43", false, 1, 1, 2, 6), Assert.Single(await SummaryAsync(1)));
    }

    [Fact]
    [Invariant("INV-250")]
    public async Task Inv250_a_disabled_customer_is_neither_in_the_summary_nor_in_the_reports_and_the_summary_has_counts_only()
    {
        var active = await _host.OrganizationAsync("Fjord Regnskap AS");
        var disabled = await _host.OrganizationAsync("Nordlys Tannklinikk AS");
        var at = DateTimeOffset.Parse("2026-10-20T08:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        await EventAsync(active, "opened", "source_change", at);
        await EventAsync(disabled, "opened", "source_change", at);
        await EventAsync(disabled, "resolved", "source_change", at);
        Assert.Equal(HttpStatusCode.OK, (await _host.LifecycleAsync(disabled, "disable")).Status);

        Assert.Equal(new Week("2026-W43", false, 1, 0, 0, 0), Assert.Single(await SummaryAsync(1)));
        var reader = await _host.SignInAsync("Reader");
        var rows = await WeekRowsAsync("2026-W42", reader);
        Assert.Equal([active.ToString()], rows.Select(r => r.GetProperty("organization").GetProperty("id").GetString()));
        var text = (await reader.GetAsync("/api/v1/findings/weekly-summary", "FindingWeeklySummary")).Body.GetRawText();
        foreach (var hidden in new[] { active.ToString(), disabled.ToString(), "Fjord", "Nordlys", "kari@" })
        {
            Assert.DoesNotContain(hidden, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    [Invariant("INV-251")]
    public async Task Inv251_weeks_outside_one_to_twenty_six_is_refused()
    {
        foreach (var weeks in new[] { "27", "0", "-1", "eight" })
        {
            var answer = await _host.Admin.GetAsync($"/api/v1/findings/weekly-summary?weeks={weeks}", "FindingWeeklySummary");
            Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (answer.Status, answer.Code));
        }
        Assert.Equal(26, (await SummaryAsync(26)).Count);
        Assert.Equal(8, (await _host.Admin.GetAsync("/api/v1/findings/weekly-summary", "FindingWeeklySummary"))
            .Body.GetProperty("weeks").GetArrayLength());
    }

    [Fact]
    [Invariant("INV-252")]
    public async Task Inv252_reports_of_a_week_accept_only_an_existing_week_up_to_the_current_one()
    {
        await _host.OrganizationAsync();
        // 2026 has 53 ISO weeks, 2027 has 52.
        foreach (var week in new[] { "2027-W53", "2026-W00", "2026-W54", "2026-43", "2026-W4", "2026-W44" })
        {
            var answer = await _host.Admin.GetAsync($"/api/v1/reports?week={week}", "OrganizationWeekReportsPage");
            Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (answer.Status, answer.Code));
        }
        var missing = await _host.Admin.GetAsync("/api/v1/reports", "OrganizationWeekReportsPage");
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (missing.Status, missing.Code));
        // The current week has no report yet; its boundaries are those createReport takes in the customer's zone.
        var current = Assert.Single(await WeekRowsAsync("2026-W43"));
        Assert.Equal(0, current.GetProperty("reports").GetArrayLength());
        Assert.Equal(DateTimeOffset.Parse("2026-10-18T22:00:00Z", System.Globalization.CultureInfo.InvariantCulture),
            current.GetProperty("periodStart").GetDateTimeOffset());
        Assert.Equal(DateTimeOffset.Parse("2026-10-25T23:00:00Z", System.Globalization.CultureInfo.InvariantCulture),
            current.GetProperty("periodEnd").GetDateTimeOffset());
        Assert.Single(await WeekRowsAsync("2026-W01"));
    }

    [Fact]
    [Invariant("INV-253")]
    public async Task Inv253_a_cursor_of_another_week_is_refused()
    {
        await _host.OrganizationAsync("Fjord Regnskap AS");
        await _host.OrganizationAsync("Nordlys Tannklinikk AS");
        var first = await _host.Admin.GetAsync("/api/v1/reports?week=2026-W41&limit=1", "OrganizationWeekReportsPage");
        var cursor = first.Body.GetProperty("nextCursor").GetString()!;
        var other = await _host.Admin.GetAsync($"/api/v1/reports?week=2026-W42&limit=1&cursor={Uri.EscapeDataString(cursor)}",
            "OrganizationWeekReportsPage");
        Assert.Equal((HttpStatusCode.BadRequest, ProblemCodes.InvalidCursor), (other.Status, other.Code));
        var next = await _host.Admin.GetAsync($"/api/v1/reports?week=2026-W41&limit=1&cursor={Uri.EscapeDataString(cursor)}",
            "OrganizationWeekReportsPage");
        Assert.Equal("Nordlys Tannklinikk AS", Assert.Single(next.Body.GetProperty("items").EnumerateArray())
            .GetProperty("organization").GetProperty("name").GetString());
        Assert.Equal(JsonValueKind.Null, next.Body.GetProperty("nextCursor").ValueKind);
    }

    [Fact]
    [Invariant("INV-354")]
    public async Task Inv354_reports_of_a_month_take_exactly_one_period_and_hold_only_monthly_reports()
    {
        var org = await _host.OrganizationAsync("Fjord Regnskap AS");
        // Today is 21 October 2026: November is after the current month; one of week and month, never both or none.
        foreach (var query in new[] { "month=2026-13", "month=2026-00", "month=2026-1", "month=2026-11", "month=2026-09&week=2026-W39", "" })
        {
            var answer = await _host.Admin.GetAsync($"/api/v1/reports?{query}", "OrganizationWeekReportsPage");
            Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (answer.Status, answer.Code));
        }
        // September in Oslo, the boundaries createReport takes; a weekly and a monthly report of September.
        var month = Assert.Single(await PeriodRowsAsync("month=2026-09"));
        Assert.Equal(DateTimeOffset.Parse("2026-08-31T22:00:00Z", System.Globalization.CultureInfo.InvariantCulture), month.GetProperty("periodStart").GetDateTimeOffset());
        Assert.Equal(DateTimeOffset.Parse("2026-09-30T22:00:00Z", System.Globalization.CultureInfo.InvariantCulture), month.GetProperty("periodEnd").GetDateTimeOffset());
        var week = Assert.Single(await WeekRowsAsync("2026-W39"));
        foreach (var (row, kind) in new[] { (month, "monthly"), (week, "weekly") })
        {
            var created = await _host.Admin.PostAsync($"/api/v1/organizations/{org}/reports",
                new { periodStart = row.GetProperty("periodStart").GetString(), periodEnd = row.GetProperty("periodEnd").GetString(), format = "html", kind },
                "Report");
            Assert.Equal(HttpStatusCode.Accepted, created.Status);
        }
        await _host.RunJobsAsync();
        var monthly = Assert.Single(Assert.Single(await PeriodRowsAsync("month=2026-09")).GetProperty("reports").EnumerateArray());
        Assert.Equal(("monthly", "ready"), (monthly.GetProperty("kind").GetString(), monthly.GetProperty("state").GetString()));
        var weekly = Assert.Single(Assert.Single(await WeekRowsAsync("2026-W39")).GetProperty("reports").EnumerateArray());
        Assert.Equal("weekly", weekly.GetProperty("kind").GetString());
        // The current month is answered, still without a report.
        Assert.Empty(Assert.Single(await PeriodRowsAsync("month=2026-10")).GetProperty("reports").EnumerateArray());
    }

    private async Task<List<JsonElement>> PeriodRowsAsync(string query)
    {
        var answer = await _host.Admin.GetAsync($"/api/v1/reports?{query}", "OrganizationWeekReportsPage");
        Assert.Equal(HttpStatusCode.OK, answer.Status);
        return answer.Body.GetProperty("items").EnumerateArray().ToList();
    }
}
