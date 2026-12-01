using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalManagedProfile(string Adapter,string RunnerId,string ImageId,string ApprovalSha256,
    string ToolVersion,string ToolSha256,string RulesRevision,IReadOnlyList<string> Checks);
public sealed record ExternalManagedCapabilities(bool Enabled,IReadOnlyList<ExternalManagedProfile> Profiles);

internal static class ExternalManagedEndpoints
{
    internal static void Map(RouteGroupBuilder group)
    {
        group.MapGet("/managed-profiles",Profiles).RequireStaff(StaffRoles.All);
        group.MapPost("/managed-runs",Create).RequireStaff(StaffRoles.Work);
        group.MapGet("/runs/{runId:guid}/execution",Get).RequireStaff(StaffRoles.All);
        group.MapPost("/runs/{runId:guid}/cancel",Cancel).RequireStaff(StaffRoles.Work);
    }

    private static async Task<IResult> Profiles(Guid organizationId,DbScopes scopes,ExternalManagedRegistry registry,
        ExternalManagedOptions options,CancellationToken ct)
    {
        await using var scope=await ExternalApi.OpenAsync(scopes,organizationId,false,ct);
        return Results.Json(new ExternalManagedCapabilities(options.Enabled,registry.List().Select(a=>new ExternalManagedProfile(
            a.Adapter,a.RunnerId,a.ImageId,ExternalManagedRegistry.Hash(a),a.ToolVersion,a.ToolSha256,a.RulesRevision,a.Checks)).ToArray()),ApiJson.Options);
    }

    private static async Task<IResult> Create(Guid organizationId,HttpContext http,RequestBodies bodies,DbScopes scopes,
        ExternalManagedRegistry registry,ExternalManagedOptions options,TimeProvider clock,CancellationToken ct)
    {
        var body=(await ExternalApi.BodyAsync<ExternalRunCreate>(bodies,http,"ExternalRunCreate")).Value;
        await using var scope=await ExternalApi.OpenAsync(scopes,organizationId,true,ct);
        if (!options.Enabled) throw new ExternalValidationException("approval_removed");
        var previous=await ExternalIntake.FindAsync(scope,body.Id,ct);
        var actor=Actor.From(http.User);
        var result=await ExternalManagedRuns.CreateAsync(scope,body.Id,body.ScopeId,body.ScopeRevision,actor.EntraUserId,registry,clock,ct);
        if (previous is null) AuditLog.Staff(scope,actor,"external.managed_run_create","external_run",result.Id.ToString("D"),http.TraceIdentifier);
        await scope.CommitAsync(ct);
        return Results.Json(result,ApiJson.Options,statusCode:201);
    }

    private static async Task<IResult> Get(Guid organizationId,Guid runId,DbScopes scopes,CancellationToken ct)
    {
        await using var scope=await ExternalApi.OpenAsync(scopes,organizationId,false,ct);
        return Results.Json(ExternalApi.Found(await ExternalExecutionData.FindAsync(scope,runId,ct)),ApiJson.Options);
    }

    private static async Task<IResult> Cancel(Guid organizationId,Guid runId,HttpContext http,DbScopes scopes,TimeProvider clock,CancellationToken ct)
    {
        await using var scope=await ExternalApi.OpenAsync(scopes,organizationId,true,ct);
        ExternalApi.Found(await ExternalExecutionData.FindAsync(scope,runId,ct,true));
        if (await ExternalExecutionData.RequestCancellationAsync(scope,runId,Actor.From(http.User).EntraUserId,clock.GetUtcNow(),ct))
            AuditLog.Staff(scope,Actor.From(http.User),"external.managed_cancel","external_run",runId.ToString("D"),http.TraceIdentifier);
        var result=await ExternalExecutionData.FindAsync(scope,runId,ct);
        await scope.CommitAsync(ct);return Results.Json(result,ApiJson.Options);
    }
}
