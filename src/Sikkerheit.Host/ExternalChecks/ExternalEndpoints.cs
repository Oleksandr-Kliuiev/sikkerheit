using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Staff API for independent external assets and explicitly authorized, operator-provided facts.</summary>
public static class ExternalEndpoints
{
    public static void Map(IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/organizations/{organizationId:guid}/external-checks");
        group.AddEndpointFilter(ExternalApi.Errors);
        group.AddEndpointFilter(ExternalRequestLimits.Filter);
        ExternalListEndpoints.Map(group);
        ExternalManagedEndpoints.Map(group);
        ExternalScheduleEndpoints.Map(group);
        group.MapGet("/assets/{assetId:guid}", GetAsset).RequireStaff(StaffRoles.All);
        group.MapPost("/assets", CreateAsset).RequireStaff(StaffRoles.AdminOnly);
        group.MapPost("/assets/{assetId:guid}/retire", RetireAsset).RequireStaff(StaffRoles.AdminOnly);
        group.MapPost("/profiles", CreateProfile).RequireStaff(StaffRoles.AdminOnly);
        group.MapGet("/profiles/{profileId:guid}/revisions/{revision:int}", GetProfile).RequireStaff(StaffRoles.All);
        group.MapPost("/scopes", CreateScope).RequireStaff(StaffRoles.AdminOnly);
        group.MapGet("/scopes/{scopeId:guid}/revisions/{revision:int}", GetScope).RequireStaff(StaffRoles.All);
        group.MapPost("/scopes/{scopeId:guid}/revisions/{revision:int}/revoke", RevokeScope).RequireStaff(StaffRoles.AdminOnly);
        group.MapPost("/runs", CreateRun).RequireStaff(StaffRoles.Work);
        group.MapGet("/runs/{runId:guid}", GetRun).RequireStaff(StaffRoles.All);
        group.MapPost("/runs/{runId:guid}/operator-report", ImportReport).RequireStaff(StaffRoles.Work);
    }

    private static async Task<IResult> GetAsset(Guid organizationId, Guid assetId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        return Results.Json(ExternalApi.Found(await ExternalAssets.FindAsync(scope, assetId, ct)), ApiJson.Options);
    }

    private static async Task<IResult> CreateAsset(Guid organizationId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = await ExternalApi.BodyAsync<ExternalAssetCreate>(bodies, http, "ExternalAssetCreate");
        var actor = Actor.From(http.User); var now = clock.GetUtcNow();
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        return await ExternalApi.CreateAsync(scope, http, "createExternalAsset", body.Value.IdempotencyKey, body.RawHash, now, async () =>
        {
            var asset = await ExternalAssets.CreateAsync(scope, Guid.CreateVersion7(), body.Value.Target, actor.EntraUserId, now, ct);
            AuditLog.Staff(scope, actor, "external.asset_create", "external_asset", asset.Id.ToString(), http.TraceIdentifier);
            return asset;
        }, ct);
    }

    private static async Task<IResult> RetireAsset(Guid organizationId, Guid assetId, HttpContext http,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        var asset = ExternalApi.Found(await ExternalAssets.FindAsync(scope, assetId, ct, true));
        ExternalApi.MatchRevision(http, asset.Revision);
        await ExternalAssets.RetireAsync(scope, assetId, asset.Revision, clock.GetUtcNow(), ct, Actor.From(http.User).EntraUserId);
        AuditLog.Staff(scope, Actor.From(http.User), "external.asset_retire", "external_asset", assetId.ToString(), http.TraceIdentifier);
        var retired = await ExternalAssets.FindAsync(scope, assetId, ct);
        await scope.CommitAsync(ct);
        return Results.Json(retired, ApiJson.Options);
    }

    private static async Task<IResult> CreateProfile(Guid organizationId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = await ExternalApi.BodyAsync<ExternalProfileCreate>(bodies, http, "ExternalProfileCreate");
        var actor = Actor.From(http.User); var now = clock.GetUtcNow(); var value = body.Value;
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        return await ExternalApi.CreateAsync(scope, http, "createExternalProfile", value.IdempotencyKey, body.RawHash, now, async () =>
        {
            var profile = new ExternalProfileRecord(Guid.CreateVersion7(), 1, value.Adapter, value.ToolVersion,
                value.ToolSha256, value.RulesRevision, value.Checks);
            await ExternalProfiles.CreateAsync(scope, profile, actor.EntraUserId, now, ct);
            AuditLog.Staff(scope, actor, "external.profile_create", "external_profile", profile.Id.ToString(), http.TraceIdentifier);
            return profile;
        }, ct);
    }

    private static async Task<IResult> GetProfile(Guid organizationId, Guid profileId, int revision, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        return Results.Json(ExternalApi.Found(await ExternalProfiles.FindAsync(scope, profileId, revision, ct)), ApiJson.Options);
    }

    private static async Task<IResult> CreateScope(Guid organizationId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = await ExternalApi.BodyAsync<ExternalScopeCreate>(bodies, http, "ExternalScopeCreate");
        var actor = Actor.From(http.User); var now = clock.GetUtcNow(); var value = body.Value;
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        return await ExternalApi.CreateAsync(scope, http, "createExternalScope", value.IdempotencyKey, body.RawHash, now, async () =>
        {
            var authorization = new ExternalScopeRecord(Guid.CreateVersion7(), 1, value.AssetId, value.AssetRevision,
                value.ProfileId, value.ProfileRevision, value.AuthorizedFrom, value.ExpiresAt, value.AuthorityReference, null);
            await ExternalScopes.CreateAsync(scope, authorization, actor.EntraUserId, now, ct);
            AuditLog.Staff(scope, actor, "external.scope_create", "external_scope", authorization.Id.ToString(), http.TraceIdentifier);
            return authorization;
        }, ct);
    }

    private static async Task<IResult> GetScope(Guid organizationId, Guid scopeId, int revision, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        return Results.Json(ExternalApi.Found(await ExternalScopes.FindAsync(scope, scopeId, revision, ct)), ApiJson.Options);
    }

    private static async Task<IResult> RevokeScope(Guid organizationId, Guid scopeId, int revision, HttpContext http,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        var value = ExternalApi.Found(await ExternalScopes.FindAsync(scope, scopeId, revision, ct, true));
        if (value.RevokedAt is null)
        {
            var now = clock.GetUtcNow();
            await ExternalScopes.RevokeAsync(scope, scopeId, revision, Actor.From(http.User).EntraUserId, now, ct);
            AuditLog.Staff(scope, Actor.From(http.User), "external.scope_revoke", "external_scope", scopeId.ToString(), http.TraceIdentifier);
            value = value with { RevokedAt = now };
            await scope.CommitAsync(ct);
        }
        return Results.Json(value, ApiJson.Options);
    }

    private static async Task<IResult> CreateRun(Guid organizationId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await ExternalApi.BodyAsync<ExternalRunCreate>(bodies, http, "ExternalRunCreate")).Value;
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        var existed = await ExternalIntake.FindAsync(scope, body.Id, ct) is not null;
        var value = await ExternalIntake.CreateRunAsync(scope, body.Id, body.ScopeId, body.ScopeRevision,
            Actor.From(http.User).EntraUserId, clock.GetUtcNow(), ct);
        if (!existed) AuditLog.Staff(scope, Actor.From(http.User), "external.run_create", "external_run", value.Id.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(value, ApiJson.Options, statusCode: 201);
    }

    private static async Task<IResult> GetRun(Guid organizationId, Guid runId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        return Results.Json(ExternalApi.Found(await ExternalIntake.FindAsync(scope, runId, ct)), ApiJson.Options);
    }

    private static async Task<IResult> ImportReport(Guid organizationId, Guid runId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, ContractSchemas schemas, TimeProvider clock, CancellationToken ct)
    {
        var (bytes, json) = await RequestBodies.ReadJsonAsync(http, ExternalReports.MaximumBytes);
        if (schemas.ValidateComponent("ExternalReport", json).Count > 0)
            throw new ApiProblemException(ProblemCodes.SchemaViolation);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        var value = await ExternalIntake.ImportOperatorReportAsync(scope, runId, bytes, clock.GetUtcNow(), ct);
        if (!value.Replayed) AuditLog.Staff(scope, Actor.From(http.User), "external.report_import", "external_run", runId.ToString(), http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(value, ApiJson.Options);
    }
}
