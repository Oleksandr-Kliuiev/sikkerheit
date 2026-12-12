using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public static class DeviceCheckReviewEndpoints
{
    public static void Map(IEndpointRouteBuilder org) => org.MapGet("/devices/{deviceId:guid}/check-review", Get)
        .RequireStaff(StaffRoles.All);

    private static async Task<IResult> Get(Guid organizationId, Guid deviceId, DbScopes scopes, AteraInventoryOptions bindings,
        BrowserVersionCatalog versions, TimeProvider clock, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var device = await Devices.FindAsync(scope, deviceId, false, ct) ?? throw new ApiProblemException(ProblemCodes.NotFound);
        var now = clock.GetUtcNow();
        var batch = await Devices.ProjectionBatchAsync(scope, deviceId, ct);
        var bound = bindings.Bindings.Any(b => b.OrganizationId == organizationId && b.DeviceId == deviceId && b.Platform == device.Platform);
        var trusted = device.Status == "active" && device.IdentityState == "ok" && device.ClockStatus == "ok";
        var usable = trusted && batch is { } id && await Devices.ProjectionUsableAsync(scope, id, ct);
        var observations = usable ? await (from o in scope.Db.Observations.AsNoTracking()
            join s in scope.Db.Subjects.AsNoTracking() on new { o.OrganizationId, Id = o.SubjectId } equals new { s.OrganizationId, s.Id }
            where o.OrganizationId == organizationId && s.DeviceId == deviceId && s.RetiredAt == null
                && o.Source == "agent" && o.ScanBatchId == batch
                && (o.CheckId == "WIN-015" || o.CheckId == "WIN-007" || o.CheckId == "MAC-010")
            select o).ToListAsync(ct) : [];
        var policy = await Policies.CurrentAsync(scope, ct);
        using var config = JsonDocument.Parse(policy!.Configuration);
        DeviceReviewFact? Fact(string check)
        {
            var rows = observations.Where(o => o.CheckId == check).ToArray();
            if (rows.Length != 1) return null;
            var row = rows[0];
            var hours = config.RootElement.GetProperty("checks").TryGetProperty(check, out var settings)
                ? settings.GetProperty("freshnessWindowHours").GetInt32() : 0;
            var quality = DeviceCheckReview.Fresh(row.ObservedAt, now, hours) ? "fresh" : "stale_or_future";
            return new(row.ObservedAt, row.CollectionStatus, row.Evidence is null ? null : JsonSerializer.Deserialize<JsonElement>(row.Evidence), quality);
        }
        var inventory = await AteraInventoryStore.LatestAsync(scope, bindings, now, ct);
        var external = trusted && bound ? inventory.GetValueOrDefault(deviceId) : null;
        return Results.Json(new DeviceCheckReviewDto(deviceId, true,
            device.Platform == "windows" ? DeviceCheckReview.Software(Fact("WIN-015"), bound ? versions.Snapshot : null, now) : null,
            DeviceCheckReview.Patches(device.Platform, external, Fact("WIN-007"), now),
            device.Platform == "macos" ? DeviceCheckReview.XProtect(Fact("MAC-010"), external, now) : null,
            usable && batch is { } currentId
                ? await DeviceDiagnosticsReader.ReadAsync(scope, deviceId, currentId, config.RootElement, now, ct)
                : null), ApiJson.Options);
    }
}
