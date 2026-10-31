using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

internal static class ExternalListEndpoints
{
    internal static void Map(IEndpointRouteBuilder group)
    {
        group.MapGet("/assets", Assets).RequireStaff(StaffRoles.All);
        group.MapGet("/profiles", Profiles).RequireStaff(StaffRoles.All);
        group.MapGet("/scopes", Scopes).RequireStaff(StaffRoles.All);
        group.MapGet("/runs", Runs).RequireStaff(StaffRoles.All);
    }

    private static async Task<IResult> Assets(Guid organizationId, HttpContext http, DbScopes scopes,
        Cursors cursors, CancellationToken ct)
    {
        const string operation = "listExternalAssets";
        var query = ExternalPageQuery.Read(http);
        var after = query.Position(cursors, organizationId, operation, "", false);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        var rows = await ExternalAssets.PageAsync(scope, after?.Id ?? Guid.Empty, query.Limit + 1, ct);
        return Results.Json(query.Page(rows, cursors, organizationId, operation, "", row => [row.Id.ToString()]), ApiJson.Options);
    }

    private static async Task<IResult> Profiles(Guid organizationId, HttpContext http, DbScopes scopes,
        Cursors cursors, CancellationToken ct)
    {
        const string operation = "listExternalProfiles";
        var query = ExternalPageQuery.Read(http, "adapter");
        var adapter = query.FilterValue;
        if (adapter is not (null or "checkdmarc" or "testssl" or "ssh-audit" or "nuclei"))
            throw new ApiProblemException(ProblemCodes.ValidationFailed);
        var filter = Cursors.Filter(("adapter", adapter));
        var after = query.Position(cursors, organizationId, operation, filter, true);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        var rows = await ExternalProfiles.PageAsync(scope, adapter, after, query.Limit + 1, ct);
        return Results.Json(query.Page(rows, cursors, organizationId, operation, filter,
            row => [row.Id.ToString(), row.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)]), ApiJson.Options);
    }

    private static async Task<IResult> Scopes(Guid organizationId, HttpContext http, DbScopes scopes,
        Cursors cursors, CancellationToken ct)
    {
        const string operation = "listExternalScopes";
        var query = ExternalPageQuery.Read(http, "assetId"); var asset = query.GuidFilter();
        var filter = Cursors.Filter(("assetId", asset?.ToString()));
        var after = query.Position(cursors, organizationId, operation, filter, true);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        var rows = await ExternalScopes.PageAsync(scope, asset, after, query.Limit + 1, ct);
        return Results.Json(query.Page(rows, cursors, organizationId, operation, filter,
            row => [row.Id.ToString(), row.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)]), ApiJson.Options);
    }

    private static async Task<IResult> Runs(Guid organizationId, HttpContext http, DbScopes scopes,
        Cursors cursors, CancellationToken ct)
    {
        const string operation = "listExternalRuns";
        var query = ExternalPageQuery.Read(http, "scopeId"); var authorization = query.GuidFilter();
        var filter = Cursors.Filter(("scopeId", authorization?.ToString()));
        var after = query.Position(cursors, organizationId, operation, filter, false);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        var rows = await ExternalIntake.PageAsync(scope, authorization, after?.Id, query.Limit + 1, ct);
        return Results.Json(query.Page(rows, cursors, organizationId, operation, filter, row => [row.Id.ToString()]), ApiJson.Options);
    }
}
