using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Shared steps of the revision records (05 «Полугодовая ревизия»).</summary>
internal static class RevisionSteps
{
    public static string Utc(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");

    public static string Path(AgentHost host, Guid? id = null, string tail = "") =>
        $"/api/v1/organizations/{host.Org}/revisions" + (id is { } value ? "/" + value : "") + tail;

    public static async Task<Guid> AdminIdAsync(AgentHost host) =>
        Guid.Parse((await host.Admin.GetAsync("/api/v1/me")).Body.GetProperty("entraUserId").GetString()!);

    public static async Task<JsonElement> CreateAsync(AgentHost host, DateTimeOffset? start, DateTimeOffset end, HttpStatusCode expected = HttpStatusCode.Created)
    {
        var created = await host.Admin.PostAsync(Path(host), new { periodStart = start is { } s ? Utc(s) : null, periodEnd = Utc(end),
            performerIds = new[] { await AdminIdAsync(host) } });
        Assert.True(created.Status == expected, created.Body.ToString());
        return created.Body;
    }

    /// <summary>A full update body made from a revision answer, changed by the edit.</summary>
    public static async Task<FakeAnswer> UpdateAsync(AgentHost host, JsonElement revision, Action<Dictionary<string, object?>>? edit = null)
    {
        var body = new Dictionary<string, object?>
        {
            ["periodEnd"] = revision.GetProperty("periodEnd").GetString(),
            ["performerIds"] = revision.GetProperty("performerIds").EnumerateArray().Select(e => e.GetString()).ToArray(),
            ["work"] = new[] { "Oppgradert Aruba 6000" },
            ["checklist"] = new[] { new { key = "ups", status = "attention", note = "Batteri gått over tid" } },
            ["devices"] = new[] { new { kind = "switch", name = "Aruba 2530", model = (string?)null, version = "YA.16.11.0018",
                action = "not_possible", note = (string?)null } },
            ["recommendations"] = revision.GetProperty("recommendations").EnumerateArray()
                .Select(r => new { id = r.GetProperty("id").GetString(), text = r.GetProperty("text").GetString(),
                    status = r.GetProperty("status").GetString() }).ToList<object>(),
            ["previousMetrics"] = Array.Empty<object>(),
        };
        edit?.Invoke(body);
        var answer = await host.Admin.SendAsync(HttpMethod.Put, Path(host, revision.GetProperty("id").GetGuid()),
            JsonSerializer.Serialize(body), null, $"\"{revision.GetProperty("revision").GetInt32()}\"");
        return new FakeAnswer(answer.Status, answer.Body);
    }

    public static async Task<JsonElement> FinalizeAsync(AgentHost host, JsonElement revision)
    {
        var answer = await host.Admin.PostAsync(Path(host, revision.GetProperty("id").GetGuid(), "/finalize"), new { }, null,
            $"\"{revision.GetProperty("revision").GetInt32()}\"");
        Assert.True(answer.Status == HttpStatusCode.OK, answer.Body.ToString());
        return answer.Body;
    }

    public sealed record FakeAnswer(HttpStatusCode Status, JsonElement Body)
    {
        public string Code => Body.GetProperty("code").GetString()!;
    }
}

[Enforcement("portal_api")]
public sealed class RevisionPortalInvariantTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private DateTimeOffset Now => _host.Clock.GetUtcNow();

    [Fact]
    [Invariant("INV-310")]
    public async Task Inv310_a_final_revision_is_not_changed()
    {
        var draft = await RevisionSteps.CreateAsync(_host, Now.AddDays(-180), Now.AddDays(-1));
        var final = await RevisionSteps.FinalizeAsync(_host, draft);
        Assert.Equal(("final", "1-" + Now.AddDays(-1).Year), (final.GetProperty("state").GetString(), final.GetProperty("number").GetString()));
        var refused = await RevisionSteps.UpdateAsync(_host, final);
        Assert.Equal((HttpStatusCode.Conflict, ProblemCodes.WorkflowTransitionForbidden), (refused.Status, refused.Code));
        Assert.Equal("final", (await _host.Admin.GetAsync(RevisionSteps.Path(_host, final.GetProperty("id").GetGuid()))).Body
            .GetProperty("state").GetString());
    }

    [Fact]
    public async Task A_check_that_left_the_policy_is_not_in_the_draft_even_as_an_earlier_number()
    {
        Assert.Equal(HttpStatusCode.Created, (await _host.NewPolicyAsync(p => p["activeCheckIds"] = new JsonArray(p["activeCheckIds"]!.AsArray()
            .Where(id => id!.GetValue<string>() != "M365-007").Select(id => id!.DeepClone()).ToArray()))).Status);
        await _host.MoveToAsync(Now.AddDays(2));
        var draft = await RevisionSteps.CreateAsync(_host, Now.AddDays(-180), Now.AddDays(-1));
        var saved = await RevisionSteps.UpdateAsync(_host, draft, body => body["previousMetrics"] = new[]
            { new { checkId = "M365-001", pass = 3, fail = 0, unknown = 0 }, new { checkId = "M365-007", pass = 4, fail = 1, unknown = 0 } });
        Assert.Equal(HttpStatusCode.OK, saved.Status);
        var read = await _host.Admin.GetAsync(RevisionSteps.Path(_host, draft.GetProperty("id").GetGuid()));
        Assert.Equal(["M365-001"], read.Body.GetProperty("previousMetrics").EnumerateArray().Select(m => m.GetProperty("checkId").GetString()!));
    }

    [Fact]
    [Invariant("INV-312")]
    public async Task Inv312_an_open_recommendation_cannot_be_left_out()
    {
        var first = await RevisionSteps.CreateAsync(_host, Now.AddDays(-180), Now.AddDays(-1));
        var saved = await RevisionSteps.UpdateAsync(_host, first, body => body["recommendations"] =
            new object[] { new { id = (Guid?)null, text = "Lage ein responsplan", status = "open" } });
        Assert.Equal(HttpStatusCode.OK, saved.Status);
        await RevisionSteps.FinalizeAsync(_host, saved.Body);
        await _host.MoveToAsync(Now.AddDays(1));
        var next = await RevisionSteps.CreateAsync(_host, null, Now.AddDays(-1).AddDays(1));
        Assert.Equal("Lage ein responsplan", next.GetProperty("recommendations")[0].GetProperty("text").GetString());
        var dropped = await RevisionSteps.UpdateAsync(_host, next, body => body["recommendations"] = Array.Empty<object>());
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (dropped.Status, dropped.Code));
        var closed = await RevisionSteps.UpdateAsync(_host, next, body => body["recommendations"] = new object[]
            { new { id = next.GetProperty("recommendations")[0].GetProperty("id").GetString(), text = "Lage ein responsplan", status = "done" } });
        Assert.Equal(HttpStatusCode.OK, closed.Status);
    }

    [Fact]
    [Invariant("INV-313")]
    public async Task Inv313_the_next_revision_starts_where_the_last_ended_and_only_one_draft_exists()
    {
        var first = await RevisionSteps.CreateAsync(_host, Now.AddDays(-180), Now.AddDays(-30));
        var second = await _host.Admin.PostAsync(RevisionSteps.Path(_host), new { periodStart = RevisionSteps.Utc(Now.AddDays(-20)),
            periodEnd = RevisionSteps.Utc(Now), performerIds = new[] { await RevisionSteps.AdminIdAsync(_host) } });
        Assert.Equal((HttpStatusCode.Conflict, ProblemCodes.WorkflowTransitionForbidden), (second.Status, second.Body.GetProperty("code").GetString()));
        await RevisionSteps.FinalizeAsync(_host, first);
        var own = await _host.Admin.PostAsync(RevisionSteps.Path(_host), new { periodStart = RevisionSteps.Utc(Now.AddDays(-20)),
            periodEnd = RevisionSteps.Utc(Now), performerIds = new[] { await RevisionSteps.AdminIdAsync(_host) } });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (own.Status, own.Body.GetProperty("code").GetString()));
        var next = await RevisionSteps.CreateAsync(_host, null, Now);
        Assert.Equal(first.GetProperty("periodEnd").GetString(), next.GetProperty("periodStart").GetString());
        Assert.Equal("2-" + Now.Year, next.GetProperty("number").GetString());
        Assert.Equal(first.GetProperty("number").GetString(), next.GetProperty("previousNumber").GetString());
    }
}

[Enforcement("schema")]
public sealed class RevisionSchemaInvariantTests
{
    [Fact]
    [Invariant("INV-311")]
    public void Inv311_a_draft_update_cannot_carry_metrics()
    {
        var schemas = new ContractSchemas();
        var body = new Dictionary<string, object?>
        {
            ["periodEnd"] = "2026-11-03T12:00:00Z", ["performerIds"] = new[] { Guid.NewGuid() }, ["work"] = Array.Empty<string>(),
            ["checklist"] = Array.Empty<object>(), ["devices"] = Array.Empty<object>(), ["recommendations"] = Array.Empty<object>(),
            ["previousMetrics"] = Array.Empty<object>(),
        };
        Assert.Empty(schemas.ValidateComponent("RevisionUpdate", JsonSerializer.SerializeToElement(body)));
        body["metrics"] = new[] { new { checkId = "SYS-003", pass = 10, fail = 0, unknown = 0, manual = false } };
        Assert.NotEmpty(schemas.ValidateComponent("RevisionUpdate", JsonSerializer.SerializeToElement(body)));
    }
}

[Enforcement("evaluator")]
public sealed class RevisionMetricInvariantTests
{
    private static CoveragePair Pair(string check, string category, string? result, bool fresh, bool active = true) =>
        new("device", Guid.NewGuid().ToString(), "PC", check, category, result, null, null, null, fresh, false, active);

    [Fact]
    [Invariant("INV-314")]
    public void Inv314_pairs_without_fresh_data_or_a_result_are_unknown_never_pass()
    {
        var rows = new[]
        {
            Pair("SYS-003", "required", "pass", fresh: true), Pair("SYS-003", "required", "pass", fresh: false),
            Pair("SYS-003", "required", null, fresh: false), Pair("SYS-003", "required", "fail", fresh: true),
            Pair("SYS-003", "informational", null, fresh: true), Pair("SYS-003", "required", "pass", fresh: true, active: false),
            Pair("SYS-003", "not_applicable", null, fresh: true),
        };
        var coverage = new CoverageResult(DateTimeOffset.UnixEpoch, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, null, null, null, rows);
        var metric = Assert.Single(Revisions.Metrics(coverage));
        Assert.Equal(new RevisionMetricDto("SYS-003", 1, 1, 3), metric);
    }
}

[Enforcement("db_rls")]
public sealed class RevisionDatabaseInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-315")]
    public async Task Inv315_revisions_are_isolated_kept_immutable_exported_and_deleted_with_the_organization()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var host = await AgentHost.StartAsync(postgres);
        var now = host.Clock.GetUtcNow();
        var draft = await RevisionSteps.CreateAsync(host, now.AddDays(-180), now.AddDays(-1));
        await RevisionSteps.FinalizeAsync(host, draft);
        var created = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = AgentHost.Oslo, reportLanguage = "nb" }, "Organization");
        var other = Guid.Parse(created.Body.GetProperty("id").GetString()!);
        await using (var foreign = await host.Scopes.OrganizationAsync(other, ct))
        {
            await using var read = new NpgsqlCommand("select count(*) from revision", foreign.Connection, foreign.Transaction);
            Assert.Equal(0L, (long)(await read.ExecuteScalarAsync(ct))!);
        }
        await using var own = await host.Scopes.OrganizationAsync(host.Org, ct);
        await using (var change = new NpgsqlCommand("update revision set work = '[]' where organization_id = @org", own.Connection, own.Transaction))
        {
            change.Parameters.AddWithValue("org", host.Org);
            await Assert.ThrowsAsync<PostgresException>(() => change.ExecuteNonQueryAsync(ct));
        }
    }

    [Fact]
    public async Task Revisions_are_exported_and_deleted_with_the_organization()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var host = await AgentHost.StartAsync(postgres);
        var now = host.Clock.GetUtcNow();
        await RevisionSteps.FinalizeAsync(host, await RevisionSteps.CreateAsync(host, now.AddDays(-180), now.AddDays(-1)));
        await using var own = await host.Scopes.OrganizationAsync(host.Org, ct);
        var exported = new Dictionary<string, int>();
        await Revisions.ExportAsync(own, (table, _, count) => { exported[table] = count; return Task.CompletedTask; }, ct);
        Assert.Equal(1, exported["revision"]);
        await Revisions.DeleteOrganizationDataAsync(own, ct);
        await using var count = new NpgsqlCommand("select count(*) from revision", own.Connection, own.Transaction);
        Assert.Equal(0L, (long)(await count.ExecuteScalarAsync(ct))!);
    }
}

/// <summary>The revision report: a draft is marked, a final one is rendered only from its snapshot.</summary>
public sealed class RevisionReportTests(PostgresFixture postgres)
{
    private static async Task<(HttpStatusCode Status, string Html, IReadOnlyDictionary<string, string> Headers)> PrintAsync(AgentHost host, Guid id)
    {
        var file = await host.Admin.DownloadAsync(RevisionSteps.Path(host, id, "/print"));
        return (file.Status, file.Text, file.Headers);
    }

    [Fact]
    public async Task Draft_is_marked_and_the_final_report_comes_from_its_snapshot()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        var now = host.Clock.GetUtcNow();
        var draft = await RevisionSteps.CreateAsync(host, now.AddDays(-180), now.AddDays(-1));
        var saved = await RevisionSteps.UpdateAsync(host, draft, body =>
        {
            body["work"] = new[] { "Oppgradert Aruba & UniFi \"6000\"" };
            body["recommendations"] = new object[] { new { id = (Guid?)null, text = "Lage ein responsplan", status = "open" } };
            body["previousMetrics"] = new object[] { new { checkId = "SYS-003", pass = 47, fail = 10, unknown = 7 } };
        });
        Assert.Equal(HttpStatusCode.OK, saved.Status);
        var id = draft.GetProperty("id").GetGuid();
        var preview = await PrintAsync(host, id);
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        Assert.Contains("Utkast", preview.Html);
        Assert.Contains("Oppgradert Aruba &amp; UniFi &quot;6000&quot;", preview.Html);
        Assert.DoesNotContain("<script", preview.Html, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("sandbox", preview.Headers["Content-Security-Policy"]);

        await RevisionSteps.FinalizeAsync(host, saved.Body);
        var renamed = await host.Admin.PatchAsync($"/api/v1/organizations/{host.Org}", new { name = "Nytt namn AS" });
        var final = await PrintAsync(host, id);
        Assert.DoesNotContain("Utkast", final.Html);
        Assert.Contains("Fjord AS", final.Html);
        Assert.DoesNotContain("Nytt namn AS", final.Html);
        Assert.Contains("Lage ein responsplan", final.Html);
        Assert.Contains("1-" + now.AddDays(-1).Year, final.Html);
        Assert.Contains("Tallene fra forrige revisjon er hentet fra det tidligere regnearket", final.Html);
        Assert.Equal(2, (await host.AuditAsync("revision.download")).Count);
        _ = renamed;
    }
}
