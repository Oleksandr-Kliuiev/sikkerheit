using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.NativeHostQualification;

internal sealed class ProbeFailure(string reason) : Exception(reason);

internal sealed class NativeApi(HttpClient client) : IDisposable
{
    private static readonly ContractSchemas Schemas = new();
    private string? csrf;
    public static void Require(bool condition, string reason) { if (!condition) throw new ProbeFailure(reason); }

    public async Task LoginAsync(string role, CancellationToken ct)
    {
        using var response = await client.PostAsJsonAsync("/auth/dev/login",
            new { entraUserId = Guid.NewGuid(), displayName = "Native synthetic " + role, roles = new[] { role } }, ct);
        Require(response.StatusCode == HttpStatusCode.OK, "development_login_failed");
        csrf = (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("csrfToken").GetString();
    }

    public async Task<JsonElement> SendAsync(HttpMethod method, string path, object? body, string schema,
        CancellationToken ct, HttpStatusCode expected = HttpStatusCode.OK, bool useCsrf = true)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null) request.Content = JsonContent.Create(body, options: ApiJson.Options);
        if (useCsrf && csrf is not null) request.Headers.Add("X-CSRF-Token", csrf);
        using var response = await client.SendAsync(request, ct);
        Require(response.StatusCode == expected, "http_status_" + (int)response.StatusCode + "_expected_" + (int)expected);
        var value = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        Require(Schemas.ValidateComponent((int)expected >= 400 ? "Problem" : schema, value).Count == 0, "response_schema_" + schema);
        return value;
    }

    public Task<JsonElement> GetAsync(string path, string schema, CancellationToken ct) => SendAsync(HttpMethod.Get, path, null, schema, ct);
    public Task<JsonElement> CreateAsync(string path, object body, string schema, CancellationToken ct) =>
        SendAsync(HttpMethod.Post, path, body, schema, ct, HttpStatusCode.Created);
    public void Dispose() => client.Dispose();
}

internal sealed record NativeCase(Guid Org, Guid Asset, Guid Profile, Guid Scope, Guid Run)
{
    public string Path => $"/api/v1/organizations/{Org}/external-checks";
    public string RunPath => Path + $"/runs/{Run}";
    public object QueueBody => new { id = Run, scopeId = Scope, scopeRevision = 1 };

    public static async Task<NativeCase> CreateAsync(NativeApi api, string image, CancellationToken ct,
        string host = "example.test", string authority = "NATIVE-SYNTHETIC-ONLY")
    {
        var org = await api.CreateAsync("/api/v1/organizations", new
            { name = "Native scanner qualification", timezone = "Europe/Oslo", reportLanguage = "en" }, "Organization", ct);
        var id = org.GetProperty("id").GetGuid(); var path = $"/api/v1/organizations/{id}/external-checks";
        var asset = await api.CreateAsync(path + "/assets", new { idempotencyKey = Guid.NewGuid(),
            target = new { kind = "domain", host, service = (string?)null, port = (int?)null } }, "ExternalAsset", ct);
        var profile = await api.CreateAsync(path + "/profiles", new { idempotencyKey = Guid.NewGuid(), adapter = "checkdmarc",
            toolVersion = "6.0.4", toolSha256 = NativeFactory.Wheel, rulesRevision = image, checks = NativeFactory.Checks }, "ExternalProfile", ct);
        var scope = await api.CreateAsync(path + "/scopes", new { idempotencyKey = Guid.NewGuid(),
            assetId = asset.GetProperty("id").GetGuid(), assetRevision = 1, profileId = profile.GetProperty("id").GetGuid(), profileRevision = 1,
            authorizedFrom = UtcTimeConverter.Format(DateTimeOffset.UtcNow.AddSeconds(-1)),
            expiresAt = UtcTimeConverter.Format(DateTimeOffset.UtcNow.AddHours(1)), authorityReference = authority }, "ExternalScope", ct);
        return new(id, asset.GetProperty("id").GetGuid(), profile.GetProperty("id").GetGuid(), scope.GetProperty("id").GetGuid(), Guid.NewGuid());
    }
}
