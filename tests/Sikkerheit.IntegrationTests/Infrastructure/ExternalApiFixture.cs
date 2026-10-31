using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Independent synthetic asset; no Graph connection and no network probes.</summary>
public sealed class ExternalApiFixture : IAsyncDisposable
{
    public required ApiFactory Factory { get; init; }
    public required StaffClient Admin { get; init; }
    public required StaffClient Technician { get; init; }
    public required Guid Org { get; init; }
    public required Guid Asset { get; init; }
    public required Guid Profile { get; init; }
    public required Guid Scope { get; init; }
    public required Guid Run { get; init; }
    public string OrganizationPath => $"/api/v1/organizations/{Org}";
    public string Path => OrganizationPath + "/external-checks";

    public static async Task<ExternalApiFixture> CreateAsync(PostgresFixture postgres,Action<ApiFactory>? configure=null,bool managedProfile=false)
    {
        var factory = await ApiFactory.CreateAsync(postgres);
        configure?.Invoke(factory);
        factory.Clock.SetLocal("Europe/Oslo", 2026, 10, 29, 12);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var tech = await StaffClient.SignInAsync(factory, "Technician");
        var org = await admin.PostAsync("/api/v1/organizations", new { name = "External only", timezone = "Europe/Oslo", reportLanguage = "nb" }, "Organization");
        Assert.Equal(HttpStatusCode.Created, org.Status);
        var id = org.Body.GetProperty("id").GetGuid(); var path = $"/api/v1/organizations/{id}/external-checks";
        var create = new { idempotencyKey = Guid.NewGuid(), target = new { kind = "domain", host = "EXAMPLE.TEST.", service = (string?)null, port = (int?)null } };
        var asset = await admin.PostAsync(path + "/assets", create, "ExternalAsset");
        Assert.Equal(HttpStatusCode.Created, asset.Status);
        var repeat = await admin.PostAsync(path + "/assets", create, "ExternalAsset");
        Assert.Equal(asset.Body.GetRawText(), repeat.Body.GetRawText());
        Assert.Equal("example.test", asset.Body.GetProperty("target").GetProperty("host").GetString());
        var profileBody = new { idempotencyKey = Guid.NewGuid(), adapter = "checkdmarc", toolVersion = managedProfile ? "6.0.4" : "synthetic-1",
            toolSha256 = new string('a', 64), rulesRevision = "sha256:" + new string('b', 64), checks = new[] { "spf", "dmarc" } };
        var profile = await admin.PostAsync(path + "/profiles", profileBody, "ExternalProfile");
        Assert.Equal(HttpStatusCode.Created, profile.Status);
        Assert.Equal(profile.Body.GetRawText(), (await admin.PostAsync(path + "/profiles", profileBody, "ExternalProfile")).Body.GetRawText());
        var scopeBody = new { idempotencyKey = Guid.NewGuid(), assetId = asset.Body.GetProperty("id").GetGuid(), assetRevision = 1,
            profileId = profile.Body.GetProperty("id").GetGuid(), profileRevision = 1,
            authorizedFrom = UtcTimeConverter.Format(factory.Clock.GetUtcNow()),
            expiresAt = UtcTimeConverter.Format(factory.Clock.GetUtcNow().AddDays(1)), authorityReference = "synthetic-authorization" };
        var scope = await admin.PostAsync(path + "/scopes", scopeBody, "ExternalScope");
        Assert.Equal(HttpStatusCode.Created, scope.Status);
        Assert.Equal(scope.Body.GetRawText(), (await admin.PostAsync(path + "/scopes", scopeBody, "ExternalScope")).Body.GetRawText());
        var runBody = new { id = Guid.NewGuid(), scopeId = scope.Body.GetProperty("id").GetGuid(), scopeRevision = 1 };
        var run = await tech.PostAsync(path + "/runs", runBody, "ExternalRun");
        Assert.Equal(HttpStatusCode.Created, run.Status);
        Assert.Equal(run.Body.GetRawText(), (await tech.PostAsync(path + "/runs", runBody, "ExternalRun")).Body.GetRawText());
        return new ExternalApiFixture { Factory = factory, Admin = admin, Technician = tech, Org = id,
            Asset = scopeBody.assetId, Profile = scopeBody.profileId, Scope = runBody.scopeId, Run = runBody.id };
    }

    public JsonObject Report() => new()
    {
        ["schemaVersion"] = "sikkerheit-external-result-v1", ["organizationId"] = Org.ToString(),
        ["runId"] = Run.ToString(), ["assetId"] = Asset.ToString(), ["scopeRevision"] = 1, ["profileRevision"] = 1,
        ["adapter"] = "checkdmarc", ["toolVersion"] = "synthetic-1", ["toolSha256"] = new string('a', 64),
        ["rulesRevision"] = "sha256:" + new string('b', 64),
        ["startedAt"] = UtcTimeConverter.Format(Factory.Clock.GetUtcNow()),
        ["completedAt"] = UtcTimeConverter.Format(Factory.Clock.GetUtcNow()), ["state"] = "completed",
        ["checks"] = new JsonArray(new JsonObject
        {
            ["checkId"] = "spf", ["status"] = "observed", ["reasonCode"] = null,
            ["facts"] = new JsonObject { ["recordPresent"] = true, ["valid"] = false, ["lookupCount"] = 11, ["allAction"] = "fail" },
        }, new JsonObject
        {
            ["checkId"] = "dmarc", ["status"] = "observed", ["reasonCode"] = null,
            ["facts"] = new JsonObject { ["recordPresent"] = true, ["valid"] = true, ["policy"] = "reject", ["subdomainPolicy"] = null },
        }),
    };

    public Task<StaffClient.Answer> ImportAsync(JsonObject? report = null) => Technician.SendAsync(HttpMethod.Post,
        Path + $"/runs/{Run}/operator-report", (report ?? Report()).ToJsonString(), "ExternalImportReceipt");

    public async Task<JsonElement[]> AuditAsync()
    {
        var answer = await Admin.GetAsync(OrganizationPath + "/audit-events?limit=100", "AuditEventPage");
        Assert.Equal(HttpStatusCode.OK, answer.Status);
        return answer.Body.GetProperty("items").EnumerateArray().Where(e =>
            e.GetProperty("action").GetString()!.StartsWith("external.", StringComparison.Ordinal)).ToArray();
    }

    public ValueTask DisposeAsync() => Factory.DisposeAsync();
}
