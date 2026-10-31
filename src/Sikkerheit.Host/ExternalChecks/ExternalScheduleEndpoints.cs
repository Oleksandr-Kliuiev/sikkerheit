using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

internal static class ExternalScheduleEndpoints
{
    internal static void Map(RouteGroupBuilder group)
    {
        group.MapGet("/schedules", List).RequireStaff(StaffRoles.All);
        group.MapGet("/schedules/{scheduleId:guid}", Get).RequireStaff(StaffRoles.All);
        group.MapPost("/schedules", Create).RequireStaff(StaffRoles.AdminOnly);
        group.MapPost("/schedules/{scheduleId:guid}/disable", Disable).RequireStaff(StaffRoles.AdminOnly);
    }

    private static async Task<IResult> List(Guid organizationId, HttpContext http, DbScopes scopes, Cursors cursors, CancellationToken ct)
    {
        const string operation = "listExternalSchedules";
        var query = ExternalPageQuery.Read(http);
        var after = query.Position(cursors, organizationId, operation, "", false);
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        var rows = await ExternalSchedules.PageAsync(scope, after?.Id, query.Limit + 1, ct);
        return Results.Json(query.Page(rows, cursors, organizationId, operation, "", row => [row.Id.ToString("D")]), ApiJson.Options);
    }

    private static async Task<IResult> Get(Guid organizationId, Guid scheduleId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, false, ct);
        return Results.Json(ExternalApi.Found(await ExternalSchedules.FindAsync(scope, scheduleId, ct)), ApiJson.Options);
    }

    private static async Task<IResult> Create(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes,
        ExternalManagedRegistry registry, ExternalManagedOptions options, TimeProvider clock, CancellationToken ct)
    {
        var body = await ExternalApi.BodyAsync<ExternalScheduleCreate>(bodies, http, "ExternalScheduleCreate");
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        var actor = Actor.From(http.User);
        return await ExternalApi.CreateAsync(scope, http, "createExternalSchedule", body.Value.IdempotencyKey,
            body.RawHash, clock.GetUtcNow(), async () =>
            {
                if (!options.Enabled) throw new ExternalValidationException("approval_removed");
                var value = await ExternalSchedules.CreateAsync(scope, Guid.CreateVersion7(), body.Value, actor.EntraUserId, registry, clock, ct);
                AuditLog.Staff(scope, actor, "external.schedule_create", "external_schedule", value.Id.ToString("D"), http.TraceIdentifier);
                return value;
            }, ct);
    }

    private static async Task<IResult> Disable(Guid organizationId, Guid scheduleId, HttpContext http, DbScopes scopes,
        TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await ExternalApi.OpenAsync(scopes, organizationId, true, ct);
        ExternalApi.Found(await ExternalSchedules.FindAsync(scope, scheduleId, ct, true));
        if (await ExternalSchedules.DisableAsync(scope, scheduleId, Actor.From(http.User).EntraUserId, clock.GetUtcNow(), ct))
            AuditLog.Staff(scope, Actor.From(http.User), "external.schedule_disable", "external_schedule", scheduleId.ToString("D"), http.TraceIdentifier);
        var result = await ExternalSchedules.FindAsync(scope, scheduleId, ct);
        await scope.CommitAsync(ct);
        return Results.Json(result, ApiJson.Options);
    }
}
