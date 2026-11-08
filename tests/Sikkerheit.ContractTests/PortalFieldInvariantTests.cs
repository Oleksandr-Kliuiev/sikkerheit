using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>
/// Read fields of the portal (05 «Отчёт и покрытие», «Состояния проблем», «Полугодовая ревизия»): the coverage counts of the
/// customer list are the report's fresh check points, reopenedAt is the latest reopening and the informational flag of a revision
/// metric explains an unknown without changing the counts.
/// </summary>
[Enforcement("portal_api")]
public sealed class PortalFieldInvariantTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => AgentHost.Ct;

    private static DateTimeOffset At(JsonElement value) => DateTimeOffset.Parse(value.GetString()!, CultureInfo.InvariantCulture);

    private static async Task<JsonElement> OverviewAsync(AgentHost host)
    {
        var page = await host.Admin.GetAsync("/api/v1/organizations?limit=100", "OrganizationOverviewPage");
        Assert.Equal(HttpStatusCode.OK, page.Status);
        return page.Body.GetProperty("items").EnumerateArray()
            .Single(i => i.GetProperty("organization").GetProperty("id").GetString() == host.Org.ToString());
    }

    [Fact]
    [Invariant("INV-326")]
    public async Task Inv326_the_coverage_counts_of_the_customer_list_are_the_fresh_check_points_of_the_report()
    {
        // Wednesday 14 October 2026, 09:00 in Oslo (UTC+2 until 25 October).
        await using var host = await AgentHost.StartAsync(postgres);
        var empty = await OverviewAsync(host);
        Assert.Equal((0, 0), (empty.GetProperty("freshPairs").GetInt32(), empty.GetProperty("requiredPairs").GetInt32()));
        Assert.Equal(JsonValueKind.Null, empty.GetProperty("coverageAt").ValueKind);

        // PC-A reports on Wednesday, PC-B on Saturday: on Monday 00:00 the Windows answers of PC-A are older than 72 hours.
        var first = await host.EnrolledAsync("PC-A");
        Assert.Equal(HttpStatusCode.OK, (await first.SubmitAsync(first.Batch())).Status);
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 17, 8, 0, 0, TimeSpan.Zero));
        var second = host.NewAgent("PC-B", smbiosUuid: "4C4C4544-0042-3510-8058-B4C04F4E3801",
            machineGuid: "7E2F7A2E-3B4D-4E5F-9A6B-7C8D9E0F1A3D");
        await second.EnrollOkAsync();
        await second.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await second.SubmitAsync(second.Batch())).Status);

        // Monday 19 October 00:00 in Oslo: the end of ISO week 42 and, with the clock held there, the moment of the list.
        var end = new DateTimeOffset(2026, 10, 18, 22, 0, 0, TimeSpan.Zero);
        await host.MoveToAsync(end);
        host.Clock.Freeze(end);
        await host.RunJobsAsync();
        var item = await OverviewAsync(host);
        var (fresh, required) = (item.GetProperty("freshPairs").GetInt32(), item.GetProperty("requiredPairs").GetInt32());
        // The stale answers of PC-A are pairs without a fresh answer: they stay in the denominator only.
        Assert.InRange(fresh, 1, required - 1);
        Assert.Equal((double)fresh / required, item.GetProperty("coverageAt").GetDouble(), 9);

        // The report of the week, counted at the same moment, holds the same numbers in its summary.
        var created = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/reports",
            new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" }, "Report");
        Assert.Equal(HttpStatusCode.Accepted, created.Status);
        await host.RunJobsAsync();
        var reports = await host.Admin.GetAsync($"/api/v1/organizations/{host.Org}/reports", "ReportPage");
        var report = Assert.Single(reports.Body.GetProperty("items").EnumerateArray());
        Assert.Equal("ready", report.GetProperty("state").GetString());
        Assert.Equal(item.GetProperty("coverageAt").GetDouble(), report.GetProperty("summary").GetProperty("coverageAt").GetDouble(), 9);
        Assert.Equal(fresh, report.GetProperty("summary").GetProperty("freshPairs").GetInt32());
        Assert.Equal(required, report.GetProperty("summary").GetProperty("requiredPairs").GetInt32());
        // The stored snapshot holds the same numbers.
        var reportId = report.GetProperty("id").GetGuid();
        var stored = await host.ReadAsync(scope => scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, Ct));
        var coverage = JsonDocument.Parse(stored.Snapshot!).RootElement.GetProperty("coverage");
        Assert.Equal((fresh, required), (coverage.GetProperty("freshPass").GetInt32() + coverage.GetProperty("freshFail").GetInt32(),
            coverage.GetProperty("pairs").GetInt32()));
        var file = await host.Admin.DownloadAsync($"/api/v1/organizations/{host.Org}/reports/{reportId}/download");
        Assert.Equal(HttpStatusCode.OK, file.Status);
    }

    private static DateTimeOffset? AtOrNull(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null : At(value);

    /// <summary>Moves «now» and holds it there, so the times the service writes are the moment itself.</summary>
    private static async Task HoldAsync(AgentHost host, DateTimeOffset moment)
    {
        await host.MoveToAsync(moment);
        host.Clock.Freeze(moment);
    }

    [Fact]
    [Invariant("INV-327")]
    public async Task Inv327_a_reopening_keeps_openedAt_and_reopenedAt_is_the_latest_reopened_event()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = await host.EnrolledAsync();
        static void Unprotected(JsonObject batch) => FakeAgent.ObservationOf(batch, "WIN-002")["evidence"]!["protectionStatus"] = "off";
        // 09:05 in Oslo: BitLocker protection is off, the finding opens.
        var opened = new DateTimeOffset(2026, 10, 14, 7, 5, 0, TimeSpan.Zero);
        await HoldAsync(host, opened);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch(edit: Unprotected))).Status);
        var path = $"/api/v1/organizations/{host.Org}/findings";
        var listed = await host.Admin.GetAsync(path + "?checkId=WIN-002", "FindingPage");
        var id = Assert.Single(listed.Body.GetProperty("items").EnumerateArray()).GetProperty("id").GetString();
        var finding = (await host.Admin.GetAsync($"{path}/{id}", "Finding")).Body;
        Assert.Equal((opened, (DateTimeOffset?)null), (At(finding.GetProperty("openedAt")), AtOrNull(finding.GetProperty("reopenedAt"))));

        DateTimeOffset? latest = null;
        for (var round = 1; round <= 2; round++)
        {
            // A fresh pass closes the finding: the closing does not touch reopenedAt.
            await HoldAsync(host, opened.AddMinutes(10 * round));
            Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
            finding = (await host.Admin.GetAsync($"{path}/{id}", "Finding")).Body;
            Assert.Equal(("resolved", latest), (finding.GetProperty("technicalState").GetString(), AtOrNull(finding.GetProperty("reopenedAt"))));

            // A fresh fail reopens it: reopenedAt is the time of this reopened event, openedAt stays the first opening.
            latest = opened.AddMinutes(10 * round + 5);
            await HoldAsync(host, latest.Value);
            Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch(edit: Unprotected))).Status);
            finding = (await host.Admin.GetAsync($"{path}/{id}", "Finding")).Body;
            Assert.Equal(("open", opened, latest), (finding.GetProperty("technicalState").GetString(), At(finding.GetProperty("openedAt")),
                AtOrNull(finding.GetProperty("reopenedAt"))));
            var events = await host.Admin.GetAsync($"{path}/{id}/events", "FindingEventPage");
            var last = events.Body.GetProperty("items").EnumerateArray().Last();
            Assert.Equal(("reopened", "source_change", latest), (last.GetProperty("eventType").GetString(),
                last.GetProperty("cause").GetString(), AtOrNull(last.GetProperty("occurredAt"))));
        }

        // The queue of the customer and the queue of all customers carry the same latest reopening.
        foreach (var queue in new[] { path + "?checkId=WIN-002", "/api/v1/findings?checkId=WIN-002&limit=100" })
        {
            var item = (await host.Admin.GetAsync(queue, "FindingPage")).Body.GetProperty("items").EnumerateArray()
                .Single(i => i.GetProperty("id").GetString() == id);
            Assert.Equal((opened, latest), (At(item.GetProperty("openedAt")), AtOrNull(item.GetProperty("reopenedAt"))));
        }
        Assert.Equal(["opened/source_change", "resolved/source_change", "reopened/source_change", "resolved/source_change",
            "reopened/source_change"], await host.EventsAsync("WIN-002"));
    }

    private static Dictionary<string, JsonElement> Metrics(JsonElement revision, string property) =>
        revision.GetProperty(property).EnumerateArray().ToDictionary(m => m.GetProperty("checkId").GetString()!);

    private static (int Pass, int Fail, int Unknown, bool Manual, bool Informational) Counts(JsonElement metric) =>
        (metric.GetProperty("pass").GetInt32(), metric.GetProperty("fail").GetInt32(), metric.GetProperty("unknown").GetInt32(),
            metric.GetProperty("manual").GetBoolean(), metric.GetProperty("informational").GetBoolean());

    private static async Task<JsonElement> RevisionAsync(AgentHost host, JsonElement revision)
    {
        var read = await host.Admin.GetAsync(RevisionSteps.Path(host, revision.GetProperty("id").GetGuid()), "Revision");
        Assert.Equal(HttpStatusCode.OK, read.Status);
        return read.Body;
    }

    [Fact]
    [Invariant("INV-328")]
    public async Task Inv328_an_informational_revision_metric_stays_unknown_and_takes_its_flag_from_the_policy_or_the_snapshot()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = await host.EnrolledAsync();
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["checks"]!["WIN-003"]!["assessmentMode"] = "informational")).Status);
        await host.RunJobsAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(1));
        var end = host.Clock.GetUtcNow();

        // This client's policy only reports WIN-003 (antivirus) and assesses WIN-002 (BitLocker, which passes).
        var draft = await RevisionSteps.CreateAsync(host, end.AddDays(-30), end);
        var saved = await RevisionSteps.UpdateAsync(host, draft, body =>
            body["previousMetrics"] = new object[] { new { checkId = "WIN-003", pass = 2, fail = 0, unknown = 0 } });
        Assert.Equal(HttpStatusCode.OK, saved.Status);
        var read = await RevisionAsync(host, saved.Body);
        var metrics = Metrics(read, "metrics");
        Assert.Equal((0, 0, 1, false, true), Counts(metrics["WIN-003"]));
        Assert.Equal((1, 0, 0, false, false), Counts(metrics["WIN-002"]));
        // Exactly the checks the policy only reports are marked, and none of their pairs is counted as pass or fail.
        var (policy, _) = await host.PolicyAsync();
        Assert.All(metrics, m => Assert.Equal(policy["checks"]![m.Key]!["assessmentMode"]!.GetValue<string>() == "informational",
            m.Value.GetProperty("informational").GetBoolean()));
        Assert.All(metrics.Values.Where(m => m.GetProperty("informational").GetBoolean()),
            m => Assert.Equal((0, 0), (m.GetProperty("pass").GetInt32(), m.GetProperty("fail").GetInt32())));
        // A number the technician typed in from the old workbook is never informational, even for an informational check.
        Assert.Equal((2, 0, 0, true, false), Counts(Assert.Single(Metrics(read, "previousMetrics")).Value));

        var final = await RevisionAsync(host, await RevisionSteps.FinalizeAsync(host, read));
        Assert.Equal((0, 0, 1, false, true), Counts(Metrics(final, "metrics")["WIN-003"]));

        // The policy then only reports WIN-002 as well: the final revision keeps the flags of its snapshot.
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["checks"]!["WIN-002"]!["assessmentMode"] = "informational")).Status);
        await host.RunJobsAsync();
        var kept = Metrics(await RevisionAsync(host, final), "metrics");
        Assert.Equal((1, 0, 0, false, false), Counts(kept["WIN-002"]));
        Assert.Equal((0, 0, 1, false, true), Counts(kept["WIN-003"]));

        // The next draft counts by the policy at its own end (WIN-002 is now unknown and informational); its previous metrics
        // are the stored ones of the first revision with the flags of its snapshot.
        await host.MoveToAsync(end.AddHours(2));
        var next = await RevisionAsync(host, await RevisionSteps.CreateAsync(host, null, host.Clock.GetUtcNow()));
        Assert.Equal((0, 0, 1, false, true), Counts(Metrics(next, "metrics")["WIN-002"]));
        var previous = Metrics(next, "previousMetrics");
        Assert.Equal((1, 0, 0, false, false), Counts(previous["WIN-002"]));
        Assert.Equal((0, 0, 1, false, true), Counts(previous["WIN-003"]));
    }

    [Fact]
    [Invariant("INV-328")]
    public async Task Inv328_a_final_revision_whose_snapshot_has_no_informational_list_marks_nothing()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var agent = await host.EnrolledAsync();
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => p["checks"]!["WIN-003"]!["assessmentMode"] = "informational")).Status);
        await host.RunJobsAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
        await host.MoveToAsync(host.Clock.GetUtcNow().AddHours(1));
        var now = host.Clock.GetUtcNow();
        var admin = await RevisionSteps.AdminIdAsync(host);
        // A final revision as stored before the snapshot kept its informational checks: metrics without the flag either.
        var id = Guid.CreateVersion7();
        await using (var scope = await host.Scopes.OrganizationAsync(host.Org, Ct))
        {
            await using var insert = new NpgsqlCommand("""
                insert into revision(organization_id, id, year, seq, period_start, period_end, state, performer_ids, performers,
                    metrics, snapshot, summaries, created_at, created_by, updated_at, finalized_at, finalized_by)
                values (@org, @id, 2026, 1, @start, @end, 'final', @performers, @names, @metrics, @snapshot, @summaries,
                    @end, @by, @end, @end, @by)
                """, scope.Connection, scope.Transaction);
            insert.Parameters.AddWithValue("org", host.Org);
            insert.Parameters.AddWithValue("id", id);
            insert.Parameters.AddWithValue("start", now.AddDays(-200));
            insert.Parameters.AddWithValue("end", now.AddDays(-20));
            insert.Parameters.AddWithValue("performers", new[] { admin });
            insert.Parameters.AddWithValue("by", admin);
            insert.Parameters.Add(new NpgsqlParameter("names", NpgsqlDbType.Jsonb) { Value = $$"""[{"id":"{{admin}}","name":null}]""" });
            insert.Parameters.Add(new NpgsqlParameter("metrics", NpgsqlDbType.Jsonb)
                { Value = """[{"checkId":"WIN-003","pass":0,"fail":0,"unknown":1,"manual":false}]""" });
            insert.Parameters.Add(new NpgsqlParameter("snapshot", NpgsqlDbType.Jsonb)
                { Value = """{"organizationName":"Fjord AS","language":"nb","timezone":"Europe/Oslo"}""" });
            insert.Parameters.Add(new NpgsqlParameter("summaries", NpgsqlDbType.Jsonb) { Value = """{"backups":null,"directory":null}""" });
            await insert.ExecuteNonQueryAsync(Ct);
            await scope.CommitAsync(Ct);
        }

        // WIN-003 is informational in the policy today, but the stored revision has no list to say so.
        var old = (await host.Admin.GetAsync(RevisionSteps.Path(host, id), "Revision")).Body;
        Assert.Equal((0, 0, 1, false, false), Counts(Assert.Single(Metrics(old, "metrics")).Value));
        var next = await RevisionAsync(host, await RevisionSteps.CreateAsync(host, null, now));
        Assert.Equal((0, 0, 1, false, false), Counts(Assert.Single(Metrics(next, "previousMetrics")).Value));
        Assert.True(Metrics(next, "metrics")["WIN-003"].GetProperty("informational").GetBoolean());
    }
}
