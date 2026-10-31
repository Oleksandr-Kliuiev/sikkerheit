using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class ExternalChecksListingTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task SeedRevisions(ExternalApiFixture f)
    {
        var scopes = f.Factory.Services.GetRequiredService<DbScopes>();
        await using var db = await scopes.OrganizationAsync(f.Org, Ct);
        var profile = (await ExternalProfiles.FindAsync(db, f.Profile, 1, Ct))!;
        await ExternalProfiles.CreateAsync(db, profile with { Revision = 2, Checks = new[] { "spf" } }, f.Admin.EntraUserId, f.Factory.Clock.GetUtcNow(), Ct);
        var authorization = (await ExternalScopes.FindAsync(db, f.Scope, 1, Ct))!;
        await ExternalScopes.CreateAsync(db, authorization with { Revision = 2, ProfileRevision = 2 }, f.Admin.EntraUserId, f.Factory.Clock.GetUtcNow(), Ct);
        await ExternalIntake.CreateRunAsync(db, Guid.NewGuid(), f.Scope, 2, f.Admin.EntraUserId, f.Factory.Clock.GetUtcNow(), Ct);
        await db.CommitAsync(Ct);
    }

    private static async Task<JsonElement[]> AllPages(StaffClient reader, string path, string component)
    {
        var rows = new List<JsonElement>(); string? cursor = null;
        do
        {
            var answer = await reader.GetAsync(path + (path.Contains('?', StringComparison.Ordinal) ? "&" : "?") +
                "limit=1" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)), component);
            Assert.Equal(HttpStatusCode.OK, answer.Status);
            rows.Add(Assert.Single(answer.Body.GetProperty("items").EnumerateArray()));
            cursor = answer.Body.GetProperty("nextCursor").GetString();
            Assert.True(rows.Count <= 10, "Pagination loop");
        } while (cursor is not null);
        return rows.ToArray();
    }

    [Fact]
    public async Task Profiles_scopes_and_runs_are_discoverable_with_stable_revision_pages_and_exact_filters()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        await SeedRevisions(f);
        var reader = await StaffClient.SignInAsync(f.Factory, "Reader");
        var profiles = await AllPages(reader, f.Path + "/profiles?adapter=checkdmarc", "ExternalProfilePage");
        Assert.Equal(new[] { 2, 1 }, profiles.Select(p => p.GetProperty("revision").GetInt32()));
        Assert.All(profiles, p => Assert.Equal(f.Profile, p.GetProperty("id").GetGuid()));
        var scopes = await AllPages(reader, f.Path + $"/scopes?assetId={f.Asset}", "ExternalScopePage");
        Assert.Equal(new[] { 2, 1 }, scopes.Select(p => p.GetProperty("revision").GetInt32()));
        var runs = await AllPages(reader, f.Path + $"/runs?scopeId={f.Scope}", "ExternalRunPage");
        Assert.Equal(2, runs.Length);
        Assert.Equal(2, runs.Select(p => p.GetProperty("id").GetGuid()).Distinct().Count());
        foreach (var suffix in new[] { "/profiles?adapter=testssl", $"/scopes?assetId={Guid.NewGuid()}", $"/runs?scopeId={Guid.NewGuid()}" })
            Assert.Empty((await reader.GetAsync(f.Path + suffix)).Body.GetProperty("items").EnumerateArray());
        using var anonymous = StaffClient.Anonymous(f.Factory);
        foreach (var suffix in new[] { "/profiles", "/scopes", "/runs" })
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(f.Path + suffix, Ct)).StatusCode);
    }

    [Fact]
    public async Task Cursors_cannot_cross_filters_operations_or_organizations_and_bad_queries_are_rejected()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        await SeedRevisions(f);
        var first = await f.Admin.GetAsync(f.Path + "/profiles?limit=1&adapter=checkdmarc", "ExternalProfilePage");
        var cursor = Uri.EscapeDataString(first.Body.GetProperty("nextCursor").GetString()!);
        foreach (var path in new[] { f.Path + "/profiles?adapter=testssl&cursor=" + cursor,
                     f.Path + "/scopes?cursor=" + cursor, $"/api/v1/organizations/{Guid.NewGuid()}/external-checks/profiles?adapter=checkdmarc&cursor=" + cursor })
            Assert.Equal(HttpStatusCode.BadRequest, (await f.Admin.GetAsync(path)).Status);
        first = await f.Admin.GetAsync(f.Path + $"/scopes?limit=1&assetId={f.Asset}", "ExternalScopePage");
        cursor = Uri.EscapeDataString(first.Body.GetProperty("nextCursor").GetString()!);
        Assert.Equal(HttpStatusCode.BadRequest, (await f.Admin.GetAsync(f.Path + $"/scopes?assetId={Guid.NewGuid()}&cursor=" + cursor)).Status);
        foreach (var resource in new[] { "profiles", "scopes", "runs" })
            foreach (var query in new[] { "limit=0", "limit=101", "limit=1&limit=2", "unexpected=true" })
                Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Admin.GetAsync(f.Path + "/" + resource + "?" + query)).Status);
        foreach (var query in new[] { "/profiles?adapter=unknown", "/profiles?adapter=checkdmarc&adapter=testssl",
                     "/scopes?assetId=invalid", "/runs?scopeId=invalid" })
            Assert.Equal(HttpStatusCode.UnprocessableEntity, (await f.Admin.GetAsync(f.Path + query)).Status);
    }

    [Fact]
    public async Task Filtered_foreign_lists_are_empty_and_revoked_history_is_still_visible()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var other = await f.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        var path = $"/api/v1/organizations/{other.Body.GetProperty("id").GetGuid()}/external-checks";
        foreach (var suffix in new[] { "/profiles?adapter=checkdmarc", $"/scopes?assetId={f.Asset}", $"/runs?scopeId={f.Scope}" })
            Assert.Empty((await f.Admin.GetAsync(path + suffix)).Body.GetProperty("items").EnumerateArray());
        Assert.Equal(HttpStatusCode.OK, (await f.Admin.PostAsync(f.Path + $"/scopes/{f.Scope}/revisions/1/revoke", new { })).Status);
        var history = await f.Admin.GetAsync(f.Path + $"/scopes?assetId={f.Asset}", "ExternalScopePage");
        Assert.NotNull(Assert.Single(history.Body.GetProperty("items").EnumerateArray()).GetProperty("revokedAt").GetString());
    }
}
