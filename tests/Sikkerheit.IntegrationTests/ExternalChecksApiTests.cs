using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalChecksApiTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Independent_http_intake_is_audited_idempotent_and_never_claims_managed_evidence()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var body = f.Report();
        var imported = await f.ImportAsync(body);
        Assert.Equal(HttpStatusCode.OK, imported.Status);
        Assert.Equal("operator_provided", imported.Body.GetProperty("sourceKind").GetString());
        Assert.True(imported.Body.GetProperty("coverage").GetProperty("complete").GetBoolean());
        Assert.False(imported.Body.GetProperty("replayed").GetBoolean());
        var replay = await f.ImportAsync(body);
        Assert.True(replay.Body.GetProperty("replayed").GetBoolean());
        Assert.Equal(imported.Body.GetProperty("digest").GetString(), replay.Body.GetProperty("digest").GetString());
        body["checks"]![0]!["facts"]!["valid"] = true;
        var conflict = await f.ImportAsync(body);
        Assert.Equal((HttpStatusCode.Conflict, "idempotency_conflict"), (conflict.Status, conflict.Code));
        var run = await f.Admin.GetAsync(f.Path + $"/runs/{f.Run}", "ExternalRun");
        Assert.Equal("completed", run.Body.GetProperty("state").GetString());
        Assert.Equal("operator_provided", run.Body.GetProperty("sourceKind").GetString());
        Assert.Equal(5, (await f.AuditAsync()).Length);
        Assert.All(await f.AuditAsync(), e => Assert.Equal(JsonValueKind.Null, e.GetProperty("details").ValueKind));
    }

    [Fact]
    public async Task Every_route_requires_staff_and_every_write_checks_role_and_csrf_before_binding()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var reader = await StaffClient.SignInAsync(f.Factory, "Reader");
        using var anonymous = StaffClient.Anonymous(f.Factory);
        foreach (var suffix in new[] { "/assets", $"/assets/{f.Asset}", $"/profiles/{f.Profile}/revisions/1",
                     $"/scopes/{f.Scope}/revisions/1", $"/runs/{f.Run}" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(f.Path + suffix, TestContext.Current.CancellationToken)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync(f.Path + suffix)).Status);
        }
        foreach (var suffix in new[] { "/assets", $"/assets/{f.Asset}/retire", "/profiles", "/scopes",
                     $"/scopes/{f.Scope}/revisions/1/revoke", "/runs", $"/runs/{f.Run}/operator-report" })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync(f.Path + suffix, new { })).Status);
            Assert.Equal(HttpStatusCode.Forbidden, (await f.Admin.PostAsync(f.Path + suffix, new { }, csrf: false)).Status);
            if (suffix != "/runs" && !suffix.EndsWith("/operator-report", StringComparison.Ordinal))
                Assert.Equal(HttpStatusCode.Forbidden, (await f.Technician.PostAsync(f.Path + suffix, new { })).Status);
        }
        Assert.Equal(4, (await f.AuditAsync()).Length);
    }

    [Fact]
    public async Task Foreign_ids_are_invisible_and_do_not_authorize_a_run_or_import()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var other = await f.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        var path = $"/api/v1/organizations/{other.Body.GetProperty("id").GetGuid()}/external-checks";
        foreach (var suffix in new[] { $"/assets/{f.Asset}", $"/profiles/{f.Profile}/revisions/1", $"/scopes/{f.Scope}/revisions/1", $"/runs/{f.Run}" })
            Assert.Equal(HttpStatusCode.NotFound, (await f.Admin.GetAsync(path + suffix)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Technician.PostAsync(path + "/runs",
            new { id = Guid.NewGuid(), scopeId = f.Scope, scopeRevision = 1 })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Technician.SendAsync(HttpMethod.Post,
            path + $"/runs/{f.Run}/operator-report", f.Report().ToJsonString(), null)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Admin.PostAsync(path + $"/scopes/{f.Scope}/revisions/1/revoke", new { })).Status);
        Assert.Equal(4, (await f.AuditAsync()).Length);
    }

    [Fact]
    public async Task Revocation_is_terminal_and_repeatable_and_prevents_first_receipt()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var path = f.Path + $"/scopes/{f.Scope}/revisions/1/revoke";
        var revoked = await f.Admin.PostAsync(path, new { }, "ExternalScope");
        Assert.Equal(HttpStatusCode.OK, revoked.Status);
        Assert.Equal(revoked.Body.GetRawText(), (await f.Admin.PostAsync(path, new { }, "ExternalScope")).Body.GetRawText());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.ImportAsync()).Status);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Technician.PostAsync(f.Path + "/runs",
            new { id = Guid.NewGuid(), scopeId = f.Scope, scopeRevision = 1 })).Status);
        Assert.Single(await f.AuditAsync(), e => e.GetProperty("action").GetString() == "external.scope_revoke");
    }

    [Fact]
    public async Task Retirement_checks_revision_and_invalidates_the_existing_scope()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var path = f.Path + $"/assets/{f.Asset}/retire";
        Assert.Equal((HttpStatusCode)428, (await f.Admin.PostAsync(path, new { })).Status);
        Assert.Equal(HttpStatusCode.PreconditionFailed, (await f.Admin.PostAsync(path, new { }, ifMatch: "\"2\"")).Status);
        var retired = await f.Admin.PostAsync(path, new { }, "ExternalAsset", "\"1\"");
        Assert.Equal(HttpStatusCode.OK, retired.Status);
        Assert.Equal(("retired", 2), (retired.Body.GetProperty("status").GetString(), retired.Body.GetProperty("revision").GetInt32()));
        Assert.Equal(HttpStatusCode.PreconditionFailed, (await f.Admin.PostAsync(path, new { }, ifMatch: "\"1\"")).Status);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.ImportAsync()).Status);
    }

    [Theory]
    [InlineData("provenance")]
    [InlineData("binding")]
    [InlineData("raw")]
    [InlineData("missing")]
    [InlineData("duplicate")]
    [InlineData("false-complete")]
    public async Task Malformed_or_forged_reports_leave_no_receipt(string variant)
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var body = f.Report();
        switch (variant)
        {
            case "provenance": body["sourceKind"] = "managed_runner"; break;
            case "binding": body["organizationId"] = Guid.NewGuid().ToString(); break;
            case "raw": body["checks"]![0]!["facts"]!["raw"] = "secret-must-not-be-echoed"; break;
            case "missing": body["checks"]!.AsArray().RemoveAt(0); break;
            case "duplicate": body["checks"]![1] = body["checks"]![0]!.DeepClone(); break;
            case "false-complete": body["checks"]![0]!["status"] = "skipped";
                body["checks"]![0]!["reasonCode"] = "not_executed"; body["checks"]![0]!["facts"] = null; break;
        }
        var response = await f.ImportAsync(body);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.Status);
        Assert.DoesNotContain("secret-must-not-be-echoed", response.Body.GetRawText());
        Assert.Equal("awaiting_report", (await f.Admin.GetAsync(f.Path + $"/runs/{f.Run}", "ExternalRun")).Body.GetProperty("state").GetString());
        Assert.Equal(4, (await f.AuditAsync()).Length);
    }

    [Fact]
    public async Task Duplicate_json_keys_media_type_and_size_limits_are_enforced()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var path = f.Path + $"/runs/{f.Run}/operator-report";
        var json = f.Report().ToJsonString();
        var duplicate = json.Replace("\"adapter\":\"checkdmarc\"", "\"adapter\":\"checkdmarc\",\"adapter\":\"checkdmarc\"", StringComparison.Ordinal);
        Assert.NotEqual(json, duplicate);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Technician.SendAsync(HttpMethod.Post, path, duplicate, null)).Status);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, (await f.Technician.SendAsync(HttpMethod.Post, path, json, null, contentType: "text/plain")).Status);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await f.Technician.SendAsync(HttpMethod.Post, path, new string(' ', 1048577), null)).Status);
        var key = Guid.NewGuid();
        var asset = $$$"""{"idempotencyKey":"{{{key}}}","target":{"kind":"domain","host":"other.test","host":"other.test","service":null,"port":null}}""";
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Admin.SendAsync(HttpMethod.Post, f.Path + "/assets", asset, null)).Status);
    }

    [Fact]
    public async Task Asset_pages_are_bounded_and_cursors_are_bound_to_the_organization()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        foreach (var host in new[] { "other.test", "third.test" })
            Assert.Equal(HttpStatusCode.Created, (await f.Admin.PostAsync(f.Path + "/assets", new { idempotencyKey = Guid.NewGuid(),
                target = new { kind = "domain", host, service = (string?)null, port = (int?)null } }, "ExternalAsset")).Status);
        var seen = new HashSet<Guid>(); string? cursor = null;
        do
        {
            var answer = await f.Admin.GetAsync(f.Path + "/assets?limit=1" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)), "ExternalAssetPage");
            Assert.Equal(HttpStatusCode.OK, answer.Status);
            Assert.True(seen.Add(Assert.Single(answer.Body.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid()));
            cursor = answer.Body.GetProperty("nextCursor").GetString();
        } while (cursor is not null);
        Assert.Equal(3, seen.Count);
        var first = await f.Admin.GetAsync(f.Path + "/assets?limit=1", "ExternalAssetPage");
        cursor = first.Body.GetProperty("nextCursor").GetString()!;
        var otherPath = $"/api/v1/organizations/{Guid.NewGuid()}/external-checks/assets?cursor={Uri.EscapeDataString(cursor)}";
        Assert.Equal(HttpStatusCode.BadRequest, (await f.Admin.GetAsync(otherPath)).Status);
        foreach (var query in new[] { "limit=0", "limit=101", "limit=1&limit=2", "unsupported=true" })
            Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Admin.GetAsync(f.Path + "/assets?" + query)).Status);
    }

    [Fact]
    public async Task Disabled_organization_remains_readable_but_cannot_accept_reports_or_replayed_writes()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        Assert.Equal(HttpStatusCode.OK, (await f.Admin.PostAsync(f.OrganizationPath + "/lifecycle",
            new { action = "disable", reason = "Synthetic lifecycle", idempotencyKey = Guid.NewGuid() })).Status);
        Assert.Equal(HttpStatusCode.OK, (await f.Admin.GetAsync(f.Path + $"/runs/{f.Run}", "ExternalRun")).Status);
        Assert.Equal(HttpStatusCode.Conflict, (await f.ImportAsync()).Status);
        Assert.Equal(HttpStatusCode.Conflict, (await f.Technician.PostAsync(f.Path + "/runs",
            new { id = f.Run, scopeId = f.Scope, scopeRevision = 1 })).Status);
    }
}
