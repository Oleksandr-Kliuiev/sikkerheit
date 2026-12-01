using Microsoft.EntityFrameworkCore;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Operations;

/// <summary>Tenant-scoped snapshot analysis. No policy, assessment, job, or finding is written by either endpoint.</summary>
public static class AnalysisEndpoints
{
    public static void Map(IEndpointRouteBuilder app)
    {
        var org = app.MapGroup("/api/v1/organizations/{organizationId:guid}");
        org.MapGet("/collection-quality", Quality).RequireStaff(StaffRoles.All);
        org.MapPost("/policy-impact", Impact).RequireStaff(StaffRoles.AdminOnly);
    }

    private static async Task<IResult> Quality(Guid organizationId, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationReadSnapshotAsync(organizationId, ct);
        await OrganizationEndpoints.RequireOrganizationAsync(scope, false, ct);
        var policy = await Policies.CurrentAsync(scope, ct) ?? throw new InvalidOperationException("Missing policy");
        using var document = System.Text.Json.JsonDocument.Parse(policy.Configuration);
        var facts = await SavedFacts.ReadAsync(scope, ct);
        return Results.Json(CollectionQuality.Calculate(facts, document.RootElement, policy.Version, clock.GetUtcNow()), ApiJson.Options);
    }

    private static async Task<IResult> Impact(Guid organizationId, HttpContext http, RequestBodies bodies,
        DbScopes scopes, TimeProvider clock, Organizations.StandardPolicy standard, CancellationToken ct)
    {
        var request = (await bodies.ReadAsync<PolicyRevisionCreateBody>(http, "PolicyRevisionCreate")).Value;
        if (!standard.Enabled) PolicyRules.Validate(request.Configuration, tenantKnown: true);
        await using var scope = await scopes.OrganizationReadSnapshotAsync(organizationId, ct);
        OrganizationEndpoints.RequireActive(await OrganizationEndpoints.RequireOrganizationAsync(scope, false, ct));
        var tenant = await WindowsEvaluator.ConnectedTenantAsync(scope, organizationId, ct);
        // The preview shows what would be saved: under the standard, the standard form (INV-352).
        request = request with { Configuration = standard.Apply(request.Configuration, tenant) };
        PolicyRules.Validate(request.Configuration, tenant is not null);
        var policy = await Policies.CurrentAsync(scope, ct) ?? throw new InvalidOperationException("Missing policy");
        PolicyTemplateStore.RequireVersion(http.Request.Headers.IfMatch.ToString(), policy.Version);
        var now = clock.GetUtcNow();
        using var before = System.Text.Json.JsonDocument.Parse(policy.Configuration);
        var facts = await SavedFacts.ReadAsync(scope, ct);
        var catalog = await ReleaseCatalogStore.ViewAsync(scope, ct);
        var wider = request.Configuration.GetProperty("checks").GetProperty("WIN-011").GetProperty("freshnessWindowHours").GetInt32()
            > before.RootElement.GetProperty("checks").GetProperty("WIN-011").GetProperty("freshnessWindowHours").GetInt32()
            ? request.Configuration : before.RootElement;
        var inventory = new Dictionary<Guid, Observation>();
        foreach (var device in facts.Devices.Where(d => d.Platform == "windows"))
            if (await ServerChecks.InventoryAsync(scope, device.Id, wider, now, ct) is { } row) inventory[device.Id] = row;
        facts = facts with { ServerInventory = inventory };
        // All reads share the same repeatable-read transaction and policy revision.
        return Results.Json(PolicyImpact.Calculate(facts, before.RootElement, request.Configuration, policy.Version, catalog, now), ApiJson.Options);
    }
}
