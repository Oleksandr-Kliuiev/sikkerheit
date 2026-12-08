using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Shared steps of the records on report composition (05 «Состав, шаблоны и версии отчёта»).</summary>
public abstract class ReportCompositionContext(PostgresFixture postgres) : MonthlyContractContext(postgres)
{
    protected static readonly DateTimeOffset WeekStart = DateTimeOffset.Parse("2026-10-25T23:00:00Z");
    protected static readonly DateTimeOffset WeekEnd = DateTimeOffset.Parse("2026-11-01T23:00:00Z");

    protected static object Blocks(params string[] ids) => new { blocks = ids.Select(id => new { id }).ToArray() };

    protected static string Reports(Guid org) => $"/api/v1/organizations/{org}/reports";

    protected async Task<Guid> ReadyWeekAsync(string? name = null)
    {
        var org = await Host.OrganizationAsync(name ?? "Kontrakt AS");
        await Host.MoveToAsync(2026, 11, 2, 8);
        return org;
    }

    protected async Task<JsonElement> CreateAsync(Guid org, object body)
    {
        var answer = await Host.Admin.PostAsync(Reports(org), body, "Report");
        Assert.Equal(HttpStatusCode.Accepted, answer.Status);
        return answer.Body;
    }

    protected async Task<Report> RowAsync(Guid org, Guid id)
    {
        await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
        return await db.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == id, Ct);
    }

    protected async Task<ReportSnapshot> SnapshotAsync(Guid org, Guid id) =>
        JsonSerializer.Deserialize<ReportSnapshot>((await RowAsync(org, id)).Snapshot!, ApiJson.Options)!;
}

[Enforcement("portal_api")]
public sealed class ReportCompositionPortalInvariantTests(PostgresFixture postgres) : ReportCompositionContext(postgres)
{
    [Fact]
    [Invariant("INV-329")]
    public async Task A_composition_without_a_locked_block_is_rejected_for_a_report_a_draft_and_a_template()
    {
        var org = await ReadyWeekAsync();
        var noUnknown = Blocks("wsummary", "wnew", "limits");
        var report = await Host.Admin.PostAsync(Reports(org), new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", composition = noUnknown });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (report.Status, report.Code));
        var draft = await Host.Admin.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, composition = noUnknown });
        Assert.Equal(ProblemCodes.ValidationFailed, draft.Code);
        var template = await Host.Admin.PostAsync("/api/v1/report-templates", new { kind = "weekly", name = "Uten ukjent", description = "", composition = noUnknown });
        Assert.Equal(ProblemCodes.ValidationFailed, template.Code);
        // The order keeps the answer first: a block before the summary, and the appendix before the limits, are rejected.
        Assert.Equal(ProblemCodes.ValidationFailed, (await Host.Admin.PostAsync(Reports(org), new
        {
            kind = "monthly", periodStart = Start, periodEnd = End, format = "html", composition = Blocks("done", "glance", "limits"),
        })).Code);
        Assert.Equal(ProblemCodes.ValidationFailed, (await Host.Admin.PostAsync(Reports(org), new
        {
            kind = "monthly", periodStart = Start, periodEnd = End, format = "html", composition = Blocks("glance", "appendix", "limits"),
        })).Code);
        var valid = await Host.Admin.PostAsync(Reports(org), new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", composition = Blocks("wsummary", "wunknown", "limits") }, "Report");
        Assert.Equal(HttpStatusCode.Accepted, valid.Status);
        Assert.Equal(3, valid.Body.GetProperty("composition").GetProperty("blocks").GetArrayLength());
    }

    [Fact]
    [Invariant("INV-332")]
    public async Task A_repeated_request_with_another_composition_returns_the_ready_report_unchanged()
    {
        var org = await ReadyWeekAsync();
        var created = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", composition = Blocks("wsummary", "wunknown", "limits") });
        var id = created.GetProperty("id").GetGuid();
        await Host.RunJobsAsync();
        var row = await RowAsync(org, id);
        Assert.Equal("ready", row.State);
        var repeat = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", composition = Blocks("guide", "wsummary", "wnew", "wunknown", "limits") });
        Assert.Equal(id, repeat.GetProperty("id").GetGuid());
        Assert.Equal("ready", repeat.GetProperty("state").GetString());
        var after = await RowAsync(org, id);
        Assert.Equal(row.Snapshot, after.Snapshot);
        Assert.Equal(row.Composition, after.Composition);
        Assert.Equal(["wsummary", "wunknown", "limits"], (await SnapshotAsync(org, id)).Composition!.Blocks.Select(b => b.Id));
    }

    [Fact]
    [Invariant("INV-333")]
    public async Task A_correction_is_a_new_version_of_a_ready_report_and_the_old_one_is_marked_and_still_downloads()
    {
        var org = await ReadyWeekAsync();
        var first = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html" });
        var v1 = first.GetProperty("id").GetGuid();
        // Not ready yet: nothing to correct.
        var early = await Host.Admin.PostAsync(Reports(org), new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", replacesReportId = v1 });
        Assert.Equal((HttpStatusCode.Conflict, ProblemCodes.ResourceNotReady), (early.Status, early.Code));
        await Host.RunJobsAsync();
        var original = await Host.Admin.DownloadAsync($"{Reports(org)}/{v1}/download");
        // Wrong period: a correction belongs to the period of the report it replaces.
        var wrong = await Host.Admin.PostAsync(Reports(org), new { kind = "weekly", periodStart = WeekStart.AddDays(-7), periodEnd = WeekEnd.AddDays(-7), format = "html", replacesReportId = v1 });
        Assert.Equal(ProblemCodes.ValidationFailed, wrong.Code);

        var correction = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", replacesReportId = v1, composition = Blocks("wsummary", "wunknown", "limits") });
        var v2 = correction.GetProperty("id").GetGuid();
        Assert.Equal(2, correction.GetProperty("version").GetInt32());
        Assert.Equal(v1, correction.GetProperty("replacesReportId").GetGuid());
        // Repeating the correction returns the version already asked for.
        var again = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", replacesReportId = v1 });
        Assert.Equal(v2, again.GetProperty("id").GetGuid());
        await Host.RunJobsAsync();

        var list = (await Host.Admin.GetAsync(Reports(org), "ReportPage")).Body.GetProperty("items").EnumerateArray().ToList();
        var old = list.Single(r => r.GetProperty("id").GetGuid() == v1);
        Assert.Equal(("ready", v2), (old.GetProperty("state").GetString(), old.GetProperty("replacedByReportId").GetGuid()));
        Assert.Equal(JsonValueKind.Null, list.Single(r => r.GetProperty("id").GetGuid() == v2).GetProperty("replacedByReportId").ValueKind);
        var download = await Host.Admin.DownloadAsync($"{Reports(org)}/{v1}/download");
        Assert.Equal(original.Body, download.Body);
        // The corrected file says so on its cover and in its name; the first version does neither.
        var corrected = await Host.Admin.DownloadAsync($"{Reports(org)}/{v2}/download");
        Assert.Matches("<dt>(Versjon|Version)</dt>", corrected.Text);
        Assert.DoesNotMatch("<dt>(Versjon|Version)</dt>", original.Text);
        Assert.EndsWith("-v2.html\"", corrected.Headers["Content-Disposition"], StringComparison.Ordinal);
        Assert.EndsWith("-v1.html\"", download.Headers["Content-Disposition"], StringComparison.Ordinal);
        // The draft of the next correction already says what the file will say.
        var draftHref = (await Host.Admin.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd }, "ReportPreview")).Body.GetProperty("href").GetString()!;
        Assert.Matches("<dt>(Versjon|Version)</dt><dd>3", (await Host.Admin.DownloadAsync(draftHref)).Text);
        // A second correction of the first version returns the existing one; the newest version can be corrected further.
        var third = await CreateAsync(org, new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html", replacesReportId = v2 });
        Assert.Equal((3, v2), (third.GetProperty("version").GetInt32(), third.GetProperty("replacesReportId").GetGuid()));
    }

    [Fact]
    [Invariant("INV-336")]
    public async Task A_draft_stores_nothing_and_is_served_like_the_print_document()
    {
        var org = await ReadyWeekAsync();
        await Host.RunJobsAsync();
        var (reports, jobs) = await CountsAsync(org);
        var preview = await Host.Admin.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd }, "ReportPreview");
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        var blocks = preview.Body.GetProperty("blocks").EnumerateArray().ToList();
        Assert.Contains(blocks, b => b.GetProperty("id").GetString() == "wunknown" && b.GetProperty("locked").GetBoolean() && b.GetProperty("included").GetBoolean());
        Assert.Equal(0, blocks.Single(b => b.GetProperty("id").GetString() == "wnew").GetProperty("count").GetInt32());
        var href = preview.Body.GetProperty("href").GetString()!;
        Assert.StartsWith(Reports(org) + "/preview?token=", href, StringComparison.Ordinal);
        var html = await Host.Admin.DownloadAsync(href);
        Assert.Equal(HttpStatusCode.OK, html.Status);
        Assert.Empty(new ContractSchemas().ValidateResponseHeaders("getReportPreview", 200, html.Headers));
        Assert.Equal(ReportEndpoints.PrintContentSecurityPolicy, html.Headers["Content-Security-Policy"]);
        Assert.Equal("SAMEORIGIN", html.Headers["X-Frame-Options"]);
        Assert.Contains("Utkast", html.Text, StringComparison.Ordinal);
        Assert.Equal((reports, jobs), await CountsAsync(org));
        var audit = await Host.Admin.GetAsync($"/api/v1/organizations/{org}/audit-events", "AuditEventPage");
        Assert.Contains(audit.Body.GetProperty("items").EnumerateArray(), e => e.GetProperty("action").GetString() == "report.preview");
    }

    private async Task<(int Reports, int Jobs)> CountsAsync(Guid org)
    {
        await using var scope = await Host.Scopes.PlatformAsync(Ct);
        var jobs = await scope.Db.Jobs.CountAsync(j => j.OrganizationId == org && j.Type == "report_generate", Ct);
        await using var count = new NpgsqlCommand("select count(*) from report where organization_id = @org", scope.Connection, scope.Transaction);
        count.Parameters.AddWithValue("org", org);
        var reports = (long)(await count.ExecuteScalarAsync(Ct))!;
        await scope.CommitAsync(Ct);
        return ((int)reports, jobs);
    }

    [Fact]
    [Invariant("INV-337")]
    public async Task A_reader_cannot_ask_for_a_draft()
    {
        var org = await ReadyWeekAsync();
        var reader = await Host.SignInAsync("Reader");
        var denied = await reader.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd });
        Assert.Equal((HttpStatusCode.Forbidden, ProblemCodes.Forbidden), (denied.Status, denied.Code));
        var technician = await Host.SignInAsync("Technician");
        Assert.Equal(HttpStatusCode.OK, (await technician.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd }, "ReportPreview")).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync(Reports(org), new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd, format = "html" })).Status);
    }

    [Fact]
    [Invariant("INV-338")]
    public async Task A_draft_link_is_bound_to_the_staff_member_the_customer_and_its_time()
    {
        var org = await ReadyWeekAsync();
        var other = await Host.OrganizationAsync("Annen AS");
        var href = (await Host.Admin.PostAsync(Reports(org) + "/preview", new { kind = "weekly", periodStart = WeekStart, periodEnd = WeekEnd }, "ReportPreview")).Body.GetProperty("href").GetString()!;
        var technician = await Host.SignInAsync("Technician");
        Assert.Equal(ProblemCodes.InvalidCursor, (await technician.DownloadAsync(href)).Code);
        var token = href[(href.IndexOf('=', StringComparison.Ordinal) + 1)..];
        Assert.Equal(ProblemCodes.InvalidCursor, (await Host.Admin.DownloadAsync(Reports(other) + "/preview?token=" + token)).Code);
        Assert.Equal(ProblemCodes.InvalidCursor, (await Host.Admin.DownloadAsync(Reports(org) + "/preview?token=" + token[..^4] + "AAAA")).Code);
        Host.Clock.Set(Host.Clock.GetUtcNow().AddMinutes(31));
        Assert.Equal(ProblemCodes.InvalidCursor, (await Host.Admin.DownloadAsync(href)).Code);
    }

    [Fact]
    [Invariant("INV-342")]
    public async Task A_template_has_no_field_for_a_comment_or_customer_data()
    {
        await ReadyWeekAsync();
        var answer = await Host.Admin.PostAsync("/api/v1/report-templates", new
        {
            kind = "monthly", name = "Med kommentar", description = "", composition = new { blocks = new[] { new { id = "glance" }, new { id = "limits" } }, comment = "Hei" },
        });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.SchemaViolation), (answer.Status, answer.Code));
    }

    [Fact]
    [Invariant("INV-343")]
    public async Task A_built_in_template_cannot_be_changed_only_copied()
    {
        var builtIn = Catalog.ReportBuiltInTemplates.First(t => t.Kind == "monthly");
        var answer = await Host.Admin.SendAsync(HttpMethod.Put, "/api/v1/report-templates/" + builtIn.Id,
            JsonSerializer.Serialize(new { name = "Ny", description = "", composition = new { blocks = new[] { new { id = "glance" }, new { id = "limits" } } }, archived = false }), null, ifMatch: "\"1\"");
        Assert.Equal((HttpStatusCode.Conflict, ProblemCodes.WorkflowTransitionForbidden), (answer.Status, answer.Code));
        var list = await Host.Admin.GetAsync("/api/v1/report-templates?kind=monthly", "ReportTemplatePage");
        Assert.Contains(list.Body.GetProperty("items").EnumerateArray(), t => t.GetProperty("id").GetString() == builtIn.Id && t.GetProperty("builtIn").GetBoolean());
    }

    [Fact]
    [Invariant("INV-344")]
    public async Task Only_an_admin_writes_templates_and_every_role_reads_them()
    {
        var body = new { kind = "weekly", name = "Tekniker", description = "", composition = Blocks("wsummary", "wunknown", "limits") };
        foreach (var role in new[] { "Technician", "Reader" })
        {
            var denied = await (await Host.SignInAsync(role)).PostAsync("/api/v1/report-templates", body);
            Assert.Equal((HttpStatusCode.Forbidden, ProblemCodes.Forbidden), (denied.Status, denied.Code));
        }
        var created = await Host.Admin.PostAsync("/api/v1/report-templates", body, "ReportTemplate");
        Assert.Equal(HttpStatusCode.Created, created.Status);
        var id = created.Body.GetProperty("id").GetGuid();
        var reader = await Host.SignInAsync("Reader");
        Assert.Equal("Tekniker", (await reader.GetAsync($"/api/v1/report-templates/{id}", "ReportTemplate")).Body.GetProperty("name").GetString());
        // Rename and archive go through If-Match, as with policy templates.
        var renamed = await Host.Admin.SendAsync(HttpMethod.Put, $"/api/v1/report-templates/{id}",
            JsonSerializer.Serialize(new { name = "Omdøpt", description = "ny", composition = Blocks("wsummary", "wunknown", "limits"), archived = true }), "ReportTemplate", ifMatch: "\"1\"");
        Assert.Equal((HttpStatusCode.OK, "Omdøpt", true), (renamed.Status, renamed.Body.GetProperty("name").GetString(), renamed.Body.GetProperty("archived").GetBoolean()));
        Assert.DoesNotContain((await reader.GetAsync("/api/v1/report-templates", "ReportTemplatePage")).Body.GetProperty("items").EnumerateArray(), t => t.GetProperty("id").GetGuid() == id);
        Assert.Contains((await reader.GetAsync("/api/v1/report-templates?includeArchived=true", "ReportTemplatePage")).Body.GetProperty("items").EnumerateArray(), t => t.GetProperty("id").GetGuid() == id);
    }

    [Fact]
    [Invariant("INV-345")]
    public async Task The_template_of_a_customer_is_a_weekly_one_that_is_not_archived()
    {
        var org = await ReadyWeekAsync();
        var settings = $"/api/v1/organizations/{org}/report-settings";
        var monthly = await Host.Admin.PostAsync("/api/v1/report-templates", new { kind = "monthly", name = "Månedsmal", description = "", composition = Blocks("glance", "limits") }, "ReportTemplate");
        var wrongKind = await Host.Admin.SendAsync(HttpMethod.Put, settings, JsonSerializer.Serialize(new { weeklyTemplateId = monthly.Body.GetProperty("id").GetGuid() }), null);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (wrongKind.Status, wrongKind.Code));
        var weekly = await Host.Admin.PostAsync("/api/v1/report-templates", new { kind = "weekly", name = "Ukemal", description = "", composition = Blocks("wsummary", "wunknown", "limits") }, "ReportTemplate");
        var id = weekly.Body.GetProperty("id").GetGuid();
        var saved = await Host.Admin.SendAsync(HttpMethod.Put, settings, JsonSerializer.Serialize(new { weeklyTemplateId = id }), "OrganizationReportSettings");
        Assert.Equal(id, saved.Body.GetProperty("weeklyTemplateId").GetGuid());
        Assert.Equal(id, (await Host.Admin.GetAsync(settings, "OrganizationReportSettings")).Body.GetProperty("weeklyTemplateId").GetGuid());
        // The built-in template is the default: null, and its own id means the same.
        var builtIn = Catalog.ReportBuiltInTemplates.Single(t => t.Kind == "weekly");
        var reset = await Host.Admin.SendAsync(HttpMethod.Put, settings, JsonSerializer.Serialize(new { weeklyTemplateId = builtIn.Id }), "OrganizationReportSettings");
        Assert.Equal(JsonValueKind.Null, reset.Body.GetProperty("weeklyTemplateId").ValueKind);
    }
}

[Enforcement("worker")]
public sealed class ReportCompositionWorkerInvariantTests(PostgresFixture postgres) : ReportCompositionContext(postgres)
{
    private async Task<Guid> OpenWindowsAsync(Guid org)
    {
        var finding = await Host.InsertFindingAsync(org, "SYS-002", severity: "critical", openedAt: new DateTimeOffset(2026, 9, 1, 0, 0, 0, TimeSpan.Zero), openedEvent: true);
        return finding;
    }

    [Fact]
    [Invariant("INV-330")]
    public async Task The_answers_block_stays_in_the_snapshot_and_the_html_while_it_has_items()
    {
        var org = await ReadyWeekAsync();
        await OpenWindowsAsync(org);
        var created = await CreateAsync(org, new { kind = "monthly", periodStart = Start, periodEnd = End, format = "html", composition = Blocks("glance", "done", "limits") });
        var id = created.GetProperty("id").GetGuid();
        await Host.RunJobsAsync();
        var snapshot = await SnapshotAsync(org, id);
        Assert.Equal("ready", (await RowAsync(org, id)).State);
        Assert.Equal(["glance", "asks", "done", "limits"], snapshot.Composition!.Blocks.Select(b => b.Id));
        var html = (await Host.Admin.DownloadAsync($"{Reports(org)}/{id}/download")).Text;
        Assert.Contains("data-block=\"asks\"", html, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-331")]
    public async Task A_block_left_out_is_named_and_a_sentence_about_it_changes()
    {
        var org = await ReadyWeekAsync();
        await OpenWindowsAsync(org);
        var body = new
        {
            kind = "monthly", periodStart = Start, periodEnd = End, format = "html",
            composition = new { blocks = new object[] { new { id = "glance" }, new { id = "asks" }, new { id = "done", options = new { groups = "tech" } }, new { id = "open", options = new { which = "critical" } }, new { id = "limits" } } },
        };
        var id = (await CreateAsync(org, body)).GetProperty("id").GetGuid();
        await Host.RunJobsAsync();
        var html = (await Host.Admin.DownloadAsync($"{Reports(org)}/{id}/download")).Text;
        var limits = html[html.IndexOf("data-block=\"limits\"", StringComparison.Ordinal)..];
        foreach (var name in new[] { "Slik leser du rapporten", "Teknisk vedlegg", "I orden hele måneden" })
            Assert.Contains(name, limits, StringComparison.Ordinal);
        Assert.DoesNotContain("tekniske vedlegget", html[..html.IndexOf("data-block=\"limits\"", StringComparison.Ordinal)], StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-334")]
    public async Task The_weekly_job_never_adds_a_version_by_itself()
    {
        var org = await Host.OrganizationAsync();
        await Host.MoveToAsync(2026, 10, 19, 6, 30);
        var scheduler = Host.Factory.Services.GetRequiredService<Scheduler>();
        await scheduler.RunOnceAsync(Ct);
        await Host.RunJobsAsync();
        var (start, end) = ReportPeriod.Week(TimeZoneInfo.FindSystemTimeZoneById(ContractHost.Oslo), 2026, 42);
        Guid first;
        await using (var db = await Host.Scopes.OrganizationAsync(org, Ct))
        {
            first = (await db.Db.Reports.AsNoTracking().SingleAsync(r => r.Kind == "weekly" && r.PeriodStart == start, Ct)).Id;
        }
        await Host.Admin.PostAsync(Reports(org), new { kind = "weekly", periodStart = start, periodEnd = end, format = "html", replacesReportId = first });
        await Host.RunJobsAsync();
        // The job for that week runs again (a retry after a lost lease): nothing is added, whether the latest version is the correction or not.
        await RerunWeeklyJobAsync(org);
        await Host.RunJobsAsync();
        await using var check = await Host.Scopes.OrganizationAsync(org, Ct);
        var versions = await check.Db.Reports.AsNoTracking().Where(r => r.Kind == "weekly" && r.PeriodStart == start).ToListAsync(Ct);
        Assert.Equal(2, versions.Count);
        Assert.Equal([1, 2], versions.OrderBy(v => v.Version).Select(v => v.Version));
    }

    [Fact]
    public async Task The_scheduled_weekly_report_has_the_standard_composition_whatever_template_was_chosen_earlier()
    {
        // Owner decision 2026-12-01: one standard report for every customer; a template chosen before it no longer applies.
        var org = await Host.OrganizationAsync();
        var created = await Host.Admin.PostAsync("/api/v1/report-templates", new { kind = "weekly", name = "Bare det viktigste", description = "", composition = Blocks("wsummary", "wunknown", "limits") }, "ReportTemplate");
        var template = created.Body.GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.OK, (await Host.Admin.SendAsync(HttpMethod.Put, $"/api/v1/organizations/{org}/report-settings", JsonSerializer.Serialize(new { weeklyTemplateId = template }), "OrganizationReportSettings")).Status);
        var scheduler = Host.Factory.Services.GetRequiredService<Scheduler>();
        async Task<ReportSnapshot> ScheduledAsync(int day, int week)
        {
            await Host.MoveToAsync(2026, 10, day, 6, 30);
            await scheduler.RunOnceAsync(Ct);
            await Host.RunJobsAsync();
            var (start, _) = ReportPeriod.Week(TimeZoneInfo.FindSystemTimeZoneById(ContractHost.Oslo), 2026, week);
            await using var db = await Host.Scopes.OrganizationAsync(org, Ct);
            var row = await db.Db.Reports.AsNoTracking().SingleAsync(r => r.Kind == "weekly" && r.PeriodStart == start, Ct);
            return JsonSerializer.Deserialize<ReportSnapshot>(row.Snapshot!, ApiJson.Options)!;
        }

        var scheduled = await ScheduledAsync(19, 42);
        Assert.Equal(Catalog.ReportDefaultBlocks["weekly"], scheduled.Composition!.Blocks.Select(b => b.Id));
    }

    private async Task RerunWeeklyJobAsync(Guid org)
    {
        await using var platform = await Host.Scopes.PlatformAsync(Ct);
        await using var requeue = new NpgsqlCommand("update job set state = 'queued', lease_owner = null, lease_until = null where type = 'weekly_report' and organization_id = @org and period_key = '2026-W42'",
            platform.Connection, platform.Transaction);
        requeue.Parameters.AddWithValue("org", org);
        Assert.Equal(1, await requeue.ExecuteNonQueryAsync(Ct));
        await platform.CommitAsync(Ct);
    }

    private static ReportSnapshot Snapshot(string kind, IReadOnlyList<ReportEvent> events, IReadOnlyList<ReportOpenFinding> open, IReadOnlyList<ReportDevice>? devices = null,
        MonthlyReportData? monthly = null)
    {
        var coverage = new CoverageResult(WeekEnd, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, []);
        return new ReportSnapshot(ReportSnapshot.CurrentVersion, Guid.NewGuid(), Guid.NewGuid(), "Kontrakt AS", "Europe/Oslo", "nb", "2026-W44", WeekStart, WeekEnd, WeekEnd.AddHours(1), [1],
            new("not_connected", null, null, null, null, null), null, [], events, open, [], [], coverage, false, Kind: kind, Monthly: monthly, Monitoring: new(72, 48, devices ?? []));
    }

    [Fact]
    [Invariant("INV-346")]
    public void Every_open_issue_and_every_failed_backup_job_is_in_the_week()
    {
        var subject = new ReportSubject("organization", "org", "Kontrakt AS");
        var id = Guid.NewGuid();
        var snapshot = Snapshot("weekly",
            [new(id, "SYS-004", subject, "opened", "policy_change", "warning", WeekStart.AddDays(1))],
            [new(id, "SYS-004", subject, "warning", "new", WeekStart.AddDays(1), true)]);
        snapshot = snapshot with { Backups = new(WeekEnd.AddHours(-2), true, [new("Veeam Agent", "HV01", "Natt-jobb", "fail", WeekEnd.AddDays(-8), "success", null, null, null, null, null)]) };
        var facts = new ReportFacts(snapshot);
        Assert.Empty(facts.New);
        Assert.Empty(facts.StillOpen);
        Assert.Single(facts.OpenedByChange);
        // Until v15 the weekly report names the check by its id.
        var html = ReportHtml.Render(snapshot with { SnapshotVersion = 14 });
        Assert.Contains("(SYS-004)", html, StringComparison.Ordinal);
        Assert.Contains("Natt-jobb", html, StringComparison.Ordinal);
        // A report made as v9 did not have these rows and must not get them.
        var delivered = snapshot with { SnapshotVersion = 9 };
        Assert.Empty(new ReportFacts(delivered).OpenedByChange);
        Assert.DoesNotContain("Natt-jobb", ReportHtml.Render(delivered), StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-349")]
    public void The_checklist_names_every_check_switched_on_and_never_calls_an_unanswered_one_in_order()
    {
        var fresh = WeekEnd.AddHours(-2);
        CoveragePair Pair(string type, string key, string name, string check, string category, string? result, bool isFresh, string? severity = null, bool active = true) =>
            new(type, key, name, check, category, result, severity, null, isFresh ? fresh : null, isFresh, isFresh, active);
        var rows = new List<CoveragePair>
        {
            Pair("volume", "a/c", "PC-A — C:", "WIN-002", "required", "pass", true),
            Pair("volume", "b/c", "PC-B — C:", "WIN-002", "required", null, false),
            Pair("device", "a", "PC-A", "WIN-008", "required", "pass", true),
            Pair("device", "b", "PC-B", "WIN-008", "required", "fail", true, "warning"),
            Pair("device", "c", "PC-C", "WIN-008", "required", "fail", true, "warning", active: false),
            Pair("device", "a", "PC-A", "WIN-011", "informational", null, false),
        };
        var snapshot = Snapshot("weekly", [], []) with { SnapshotVersion = ReportChecklist.DataVersion,
            Coverage = new CoverageResult(WeekEnd, 1, 4, 2, 1, 0, 0, 1, 1, 0, 0, 0.75, 0.66, 0, 4, 3, 0.75, rows) };
        var lines = ReportChecklist.Build(snapshot).ToDictionary(l => l.CheckId);
        Assert.Equal(["WIN-002", "WIN-008", "WIN-011"], lines.Keys.Order());
        // One PC without a fresh answer: unknown, not in order.
        Assert.Equal("unknown", lines["WIN-002"].State);
        Assert.Equal((2, 1), (lines["WIN-002"].Total, lines["WIN-002"].Unknown));
        // A deviation is named; a PC no longer active at the end of the period is not counted.
        Assert.Equal("warning", lines["WIN-008"].State);
        Assert.Equal(["PC-B"], lines["WIN-008"].Failing);
        Assert.Equal(2, lines["WIN-008"].Total);
        Assert.Equal(("info", "info"), (lines["WIN-011"].State, lines["WIN-011"].Group));
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("data-block=\"checks\"", html, StringComparison.Ordinal);
        Assert.Contains("Avvik på 1 av 2 PC-er: PC-B", html, StringComparison.Ordinal);
        Assert.DoesNotContain("PC-C", html, StringComparison.Ordinal);
        // A report delivered before v12 neither prints the block nor names it as left out.
        var delivered = ReportHtml.Render(snapshot with { SnapshotVersion = 11 });
        Assert.DoesNotContain("data-block=\"checks\"", delivered, StringComparison.Ordinal);
        Assert.DoesNotContain("Hva vi sjekker", delivered, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-350")]
    public void From_v13_an_informational_check_without_data_says_so_and_a_core_one_stays_in_its_area()
    {
        var at = WeekEnd.AddHours(-2);
        CoveragePair Info(string type, string key, string name, string check, string? reason) =>
            new(type, key, name, check, "informational", null, null, reason, at, false, false, true);
        var rows = new List<CoveragePair>
        {
            Info("organization", "org", "Kontrakt AS", "SYS-005", "partial_data"),
            Info("device", "a", "PC-A", "WIN-003", null),
            Info("device", "b", "PC-B", "WIN-003", null),
            Info("device", "a", "PC-A", "WIN-024", null),
            Info("device", "b", "PC-B", "WIN-024", "collector_timeout"),
            Info("device", "a", "PC-A", "WIN-011", null),
            Info("organization", "org", "Kontrakt AS", "SYS-007", "partial_data"),
        };
        var snapshot = Snapshot("weekly", [], []) with { SnapshotVersion = ReportChecklist.DataVersion,
            Coverage = new CoverageResult(WeekEnd, 1, 0, 0, 0, 0, 0, 0, 7, 0, 0, null, null, null, 0, 0, null, rows) };
        var lines = ReportChecklist.Build(snapshot).ToDictionary(l => l.CheckId);
        // A backup check without a single upload is no data, in its core area; a mail check without facts is no data outside the core.
        Assert.Equal(("nodata", "data"), (lines["SYS-005"].State, lines["SYS-005"].Group));
        Assert.Equal(("nodata", "nodata"), (lines["SYS-007"].State, lines["SYS-007"].Group));
        // A core check that only records stays among the PCs; data for the core stays with the recorded facts.
        Assert.Equal(("info", "pcs", 0), (lines["WIN-003"].State, lines["WIN-003"].Group, lines["WIN-003"].Unknown));
        Assert.Equal(("info", "info"), (lines["WIN-011"].State, lines["WIN-011"].Group));
        Assert.Equal((1, "collector_timeout"), (lines["WIN-024"].Unknown, lines["WIN-024"].Reason));
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("Ingen data er levert ennå", html, StringComparison.Ordinal);
        Assert.Contains("Data fra 1 av 2 PC-er · 1 uten data: Tidsavbrudd", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Data samles inn", html, StringComparison.Ordinal);
        // A report delivered as v12 keeps its wording.
        var delivered = ReportHtml.Render(snapshot with { SnapshotVersion = 12 });
        Assert.Contains("Data samles inn", delivered, StringComparison.Ordinal);
        Assert.DoesNotContain("Ingen data er levert", delivered, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-348")]
    public void From_v11_a_report_names_no_technician_or_ticket_and_a_reinstalled_agent_is_not_news()
    {
        var pc = new ReportSubject("device", "old", "PC-1");
        var again = pc with { Key = "new" };
        var (oldId, newId, fixedId) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var events = new List<ReportEvent>
        {
            new(oldId, "WIN-009", pc, "opened", "source_change", "critical", WeekStart.AddDays(1)),
            new(newId, "WIN-009", again, "opened", "source_change", "critical", WeekStart.AddDays(3)),
            new(oldId, "WIN-009", pc, "subject_retired", "subject_retired", "critical", WeekStart.AddDays(3)),
            new(fixedId, "WIN-002", pc, "resolved", "source_change", "critical", WeekStart.AddDays(4)),
        };
        var open = new List<ReportOpenFinding> { new(newId, "WIN-009", again, "critical", "new", WeekStart.AddDays(3), true, "4711") };
        var snapshot = Snapshot("weekly", events, open) with { Weekly = new([new(events[3], "technician", "Ola")], null) };
        var text = System.Text.RegularExpressions.Regex.Replace(ReportHtml.Render(snapshot with { SnapshotVersion = 11 }), "<[^>]+>", " ");
        Assert.DoesNotMatch("(?i)teknik|atera", text);
        Assert.DoesNotContain("(Ola)", text, StringComparison.Ordinal);
        var facts = new ReportFacts(snapshot with { SnapshotVersion = 11 });
        Assert.Equal([oldId], facts.New.Select(e => e.FindingId));
        Assert.Empty(facts.Closed);
        Assert.Equal(WeekStart.AddDays(1), facts.FirstSeen(open[0]));
        // A report delivered as v10 keeps its words and its counts.
        var delivered = snapshot with { SnapshotVersion = 10 };
        Assert.Matches("(?i)teknik", System.Text.RegularExpressions.Regex.Replace(ReportHtml.Render(delivered), "<[^>]+>", " "));
        Assert.Equal(2, new ReportFacts(delivered).New.Count);
        Assert.Single(new ReportFacts(delivered).Closed);
    }

    [Fact]
    [Invariant("INV-339")]
    public void Only_a_source_change_counts_as_improved()
    {
        var subject = new ReportSubject("device", "pc", "PC-1");
        var snapshot = Snapshot("weekly",
        [
            new(Guid.NewGuid(), "WIN-002", subject, "resolved", "source_change", "critical", WeekStart.AddDays(1)),
            new(Guid.NewGuid(), "WIN-005", subject, "policy_changed", "policy_change", "warning", WeekStart.AddDays(2)),
            new(Guid.NewGuid(), "WIN-009", subject, "subject_retired", "manual_action", "warning", WeekStart.AddDays(3)),
        ], []);
        var facts = new ReportFacts(snapshot);
        Assert.Single(facts.Improved);
        Assert.Equal(2, facts.Closed.Count);
        var html = ReportHtml.Render(snapshot);
        var text = System.Text.RegularExpressions.Regex.Replace(System.Text.RegularExpressions.Regex.Replace(html, "<[^>]+>", " "), "\\s+", " ");
        // From v15: one closed after a new check, the other two closed for other reasons and said apart.
        Assert.Contains("1 lukket", text, StringComparison.Ordinal);
        Assert.Contains("2 til lukket av andre grunner", text, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(text, "Bekreftet lukket av ny kontroll"));
        var delivered = ReportHtml.Render(snapshot with { SnapshotVersion = 14 });
        Assert.Contains("Andre lukkinger", delivered, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-340")]
    public void An_unknown_is_never_shown_as_in_order()
    {
        var silent = new ReportDevice("STILLE-PC", "windows", WeekEnd.AddDays(-100), WeekEnd.AddDays(-10), "stale", Guid.NewGuid());
        var snapshot = Snapshot("weekly", [], [], [silent]);
        var facts = new ReportFacts(snapshot);
        var unknown = Assert.Single(facts.Unknown);
        Assert.Equal(("pc", "STILLE-PC"), (unknown.Kind, unknown.Name));
        var html = ReportHtml.Render(snapshot);
        Assert.Contains("STILLE-PC: alle PC-kontroller", System.Net.WebUtility.HtmlDecode(html), StringComparison.Ordinal);
        Assert.DoesNotContain("En rolig uke", html, StringComparison.Ordinal);
        // A month with an unknown day: the family is not «in order all month».
        var day = new DateOnly(2026, 10, 1);
        var grid = new MonthlyGridRow("disk_encryption", ["WIN-002"], ["ok", "unknown"], day, false);
        var monthly = new MonthlyReportData([], [new(day, snapshot.Coverage), new(day.AddDays(1), snapshot.Coverage)], [], [grid], [], 0, 0, day, null);
        var month = ReportHtml.Render(Snapshot("monthly", [], [], [silent], monthly) with { Composition = new([new("glance"), new("held"), new("limits")]) });
        Assert.DoesNotContain("data-block=\"held\"", month, StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-341")]
    public void The_customer_pages_of_a_month_have_no_check_ids_percentages_or_account_names()
    {
        var user = new ReportSubject("user", "u1", "kari@example.test");
        var day = new DateOnly(2026, 10, 1);
        var monthly = new MonthlyReportData([], [new(day, new(End, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, []))], [], [], [], 0, 0, day, null, 0, []);
        var snapshot = Snapshot("monthly", [new(Guid.NewGuid(), "M365-001", user, "opened", "source_change", "warning", WeekStart)], [new(Guid.NewGuid(), "M365-001", user, "warning", "new", WeekStart, true)], null, monthly);
        var html = ReportHtml.Render(snapshot);
        var client = html[..html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)];
        var text = System.Text.RegularExpressions.Regex.Replace(client[client.IndexOf("</style>", StringComparison.Ordinal)..], "<[^>]+>", " ");
        Assert.DoesNotContain("kari@example.test", text, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"M365-\d{3}", text);
        Assert.DoesNotContain("%", text, StringComparison.Ordinal);
        // The appendix may name them for the IT contact.
        Assert.Contains("M365-001", html[html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)..], StringComparison.Ordinal);
    }

    [Fact]
    [Invariant("INV-355")]
    public void From_v15_open_issues_are_one_row_per_check_without_ids_and_pcs_in_atera_without_the_agent_are_not_checked()
    {
        var devices = Enumerable.Range(1, 3).Select(i => new ReportDevice($"PC-{i}", "windows", WeekStart.AddDays(-30), WeekEnd.AddHours(-1), "fresh", Guid.NewGuid())).ToList();
        var org = new ReportSubject("organization", "org", "Kontrakt AS");
        ReportOpenFinding Admin(int i) => new(Guid.NewGuid(), "WIN-008", new("device", $"d{i}", $"PC-{i}"), "warning", "new", WeekStart.AddDays(1), true);
        var restart = new ReportOpenFinding(Guid.NewGuid(), "WIN-007", new("device", "d1", "PC-1"), "warning", "new", WeekStart.AddDays(2), true);
        var bitlocker = new ReportOpenFinding(Guid.NewGuid(), "WIN-002", new("volume", "d2/c", "PC-2 — C:"), "critical", "new", WeekStart.AddDays(-20), false);
        var coverage = new ReportOpenFinding(Guid.NewGuid(), "SYS-004", org, "warning", "new", WeekStart.AddDays(1), true);
        var mfa = new ReportOpenFinding(Guid.NewGuid(), "M365-001", new("user", "u1", "ole@kontrakt.example"), "warning", "new", WeekStart.AddDays(-10), false);
        // Local admins came with a change of the checks, the restart was found by a collection: only the restart is a new issue.
        var snapshot = Snapshot("weekly", [new(restart.FindingId, "WIN-007", restart.Subject, "opened", "source_change", "warning", WeekStart.AddDays(2))],
            [Admin(1), Admin(2), Admin(3), restart, bitlocker, coverage, mfa], devices) with
        {
            AgentCoverage = new ReportAgentCoverage(5, 2, WeekEnd.AddHours(-1)),
        };
        var html = ReportHtml.Render(snapshot);
        var appendix = html.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal);
        Assert.True(appendix > 0);
        var client = html[..appendix];
        // One row per check with its risk and scope; no check id on the customer's pages, only in the appendix.
        Assert.Contains("Brukere med lokale administratorrettigheter", client, StringComparison.Ordinal);
        Assert.Contains("3 av 3 PC-er", client, StringComparison.Ordinal);
        Assert.Contains("Skadevare som startes av brukeren", client, StringComparison.Ordinal);
        foreach (var id in new[] { "WIN-008", "WIN-007", "WIN-002", "M365-001", "SYS-004" })
        {
            Assert.DoesNotContain(id, client, StringComparison.Ordinal);
            Assert.Contains(id, html[appendix..], StringComparison.Ordinal);
        }
        // At most three priority actions: critical first, then the fixed order of the checks.
        var priorities = html.Split("<ol class=\"prio\">")[1].Split("</ol>")[0];
        Assert.Equal(3, priorities.Split("<li>").Length - 1);
        Assert.True(priorities.IndexOf("BitLocker", StringComparison.Ordinal) < priorities.IndexOf("MFA", StringComparison.Ordinal));
        Assert.True(priorities.IndexOf("MFA", StringComparison.Ordinal) < priorities.IndexOf("Start PC-1", StringComparison.Ordinal));
        Assert.DoesNotContain("administratorrettigheter", priorities, StringComparison.Ordinal);
        // The issues opened by a change of checks are a figure of their own, not new issues.
        Assert.Contains("avvik fra nye kontroller", client, StringComparison.Ordinal);
        Assert.Contains("1 nytt avvik ble registrert", client, StringComparison.Ordinal);
        // PCs in Atera without the agent are named as not checked; SYS-004 is not also a row; backup without a source is not checked.
        Assert.Contains("2 av 5 PC-er i Atera", client, StringComparison.Ordinal);
        Assert.Contains("Sikkerhetskopieringen er ikke koblet til Sikkerheit", client, StringComparison.Ordinal);
        Assert.DoesNotContain("Dekning av enheter", client, StringComparison.Ordinal);
        Assert.DoesNotContain("problem", client, StringComparison.OrdinalIgnoreCase);
        // The monthly report shows its open issues the same way, without an account name.
        var monthHtml = ReportHtml.Render(snapshot with { Kind = "monthly", Monthly = new MonthlyReportData([], [new(new DateOnly(2026, 10, 1), snapshot.Coverage)], [], [], [], 0, 0, new DateOnly(2026, 10, 1), null, 0, []) });
        var month = monthHtml[..monthHtml.IndexOf("data-block=\"appendix\"", StringComparison.Ordinal)];
        Assert.Contains("Brukere med lokale administratorrettigheter", month, StringComparison.Ordinal);
        Assert.DoesNotContain("ole@kontrakt.example", month, StringComparison.Ordinal);
        // A report delivered as v14 keeps its layout: no table, no appendix, no Atera line.
        var delivered = ReportHtml.Render(snapshot with { SnapshotVersion = 14 });
        Assert.Contains("(WIN-008)", delivered, StringComparison.Ordinal);
        Assert.DoesNotContain("data-block=\"appendix\"", delivered, StringComparison.Ordinal);
        Assert.DoesNotContain("i Atera", delivered, StringComparison.Ordinal);
        Assert.DoesNotContain("Teknisk vedlegg", delivered, StringComparison.Ordinal);
    }
}

[Enforcement("db_rls")]
public sealed class ReportVersionDatabaseInvariantTests(PostgresFixture postgres) : ReportCompositionContext(postgres)
{
    [Fact]
    [Invariant("INV-335")]
    public async Task A_second_version_without_an_author_is_rejected_by_the_database()
    {
        var org = await Host.OrganizationAsync();
        await using var scope = await Host.Scopes.OrganizationAsync(org, Ct);
        var first = Guid.CreateVersion7();
        await Insert(scope, org, first, 1, null, Host.Clock.GetUtcNow());
        // The same version, or a later one without its author or the report it replaces, cannot be stored.
        await Assert.ThrowsAsync<PostgresException>(() => Insert(scope, org, Guid.CreateVersion7(), 2, null, Host.Clock.GetUtcNow()));
        await scope.DisposeAsync();
        await using var second = await Host.Scopes.OrganizationAsync(org, Ct);
        await Assert.ThrowsAsync<PostgresException>(() => Insert(second, org, Guid.CreateVersion7(), 2, first, null));
    }

    private static async Task Insert(DbScope scope, Guid org, Guid id, int version, Guid? replaces, DateTimeOffset? createdAt)
    {
        await using var insert = new NpgsqlCommand("""
            insert into report (organization_id, id, kind, period_start, period_end, timezone, language, format, state, created_at, created_by, version, replaces_report_id)
            values (@org, @id, 'weekly', '2026-10-05T00:00:00Z', '2026-10-12T00:00:00Z', 'Europe/Oslo', 'nb', 'html', 'queued', @now, @by, @version, @replaces)
            """, scope.Connection, scope.Transaction);
        insert.Parameters.AddWithValue("org", org);
        insert.Parameters.AddWithValue("id", id);
        insert.Parameters.AddWithValue("now", createdAt ?? DateTimeOffset.UtcNow);
        // A first version has an author here too: the point is version > 1 without one.
        insert.Parameters.AddWithValue("by", version == 2 && replaces is not null ? DBNull.Value : (object)Guid.NewGuid());
        insert.Parameters.AddWithValue("version", version);
        insert.Parameters.AddWithValue("replaces", (object?)replaces ?? DBNull.Value);
        await insert.ExecuteNonQueryAsync(ContractHost.Ct);
    }
}
