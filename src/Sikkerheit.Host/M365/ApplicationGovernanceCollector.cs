using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Host.M365;

/// <summary>Application metadata and grants only. Never requests secret values, mail or file content.</summary>
public sealed class ApplicationGovernanceCollector(GraphClient graph, TimeProvider clock)
{
    public async Task<JsonObject> CollectAsync(Guid tenant, CancellationToken ct)
    {
        var principals = await graph.GetAllPagesAsync(tenant,
            "v1.0/servicePrincipals?$select=id,appId,accountEnabled,appRoles,oauth2PermissionScopes&$top=100", GraphLimit.Default, ct, 10);
        var registrations = await graph.GetAllPagesAsync(tenant,
            "v1.0/applications?$select=id,appId,keyCredentials,passwordCredentials&$top=100", GraphLimit.Default, ct, 10);
        var delegated = await graph.GetAllPagesAsync(tenant,
            "v1.0/oauth2PermissionGrants?$select=clientId,resourceId,scope&$top=100", GraphLimit.Default, ct, 20);
        var complete = principals.Complete && registrations.Complete && delegated.Complete;
        var resources = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        var local = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        var principalsComplete = principals.Complete;
        foreach (var item in principals.Items) if (!resources.TryAdd(Id(item, "id"), item)) principalsComplete = false;
        if (!principalsComplete) complete = false;
        foreach (var item in registrations.Items) if (!local.TryAdd(Id(item, "appId"), item)) complete = false;
        var delegatedComplete = delegated.Complete && !delegated.Items.Any(g =>
            !Guid.TryParse(String(g, "clientId"), out _) || !Guid.TryParse(String(g, "resourceId"), out _)
            || String(g, "scope") is null);
        if (!delegatedComplete) complete = false;
        var result = new JsonArray();
        var provisioned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var principal in resources.Values)
        {
            var id = Id(principal, "id"); var appId = Id(principal, "appId");
            provisioned.Add(appId);
            var permissionsComplete = principalsComplete && delegatedComplete;
            var permissions = new HashSet<string>(StringComparer.Ordinal);
            var scopes = new HashSet<string>(StringComparer.Ordinal);
            var assignments = await graph.GetAllPagesAsync(tenant,
                $"v1.0/servicePrincipals/{id}/appRoleAssignments?$select=resourceId,appRoleId&$top=100", GraphLimit.Default, ct, 5);
            permissionsComplete &= assignments.Complete;
            foreach (var grant in assignments.Items)
            {
                if (!resources.TryGetValue(Id(grant, "resourceId"), out var resource)
                    || !resource.TryGetProperty("appRoles", out var roles) || roles.ValueKind != JsonValueKind.Array)
                { permissionsComplete = false; continue; }
                var roleId = Id(grant, "appRoleId");
                if (roleId == Guid.Empty.ToString()) continue; // Default app assignment carries no application permission.
                var matches = roles.EnumerateArray().Where(r => String(r, "id")?.Equals(roleId, StringComparison.OrdinalIgnoreCase) == true).ToArray();
                if (matches.Length != 1 || Qualified(resource, String(matches[0], "value")) is not { } name)
                { permissionsComplete = false; continue; }
                permissions.Add(name);
            }
            foreach (var grant in delegated.Items.Where(g => String(g, "clientId")?.Equals(id, StringComparison.OrdinalIgnoreCase) == true))
            {
                if (!resources.TryGetValue(Id(grant, "resourceId"), out var resource) || String(grant, "scope") is not { } raw)
                { permissionsComplete = false; continue; }
                foreach (var scope in raw.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (Qualified(resource, scope) is { } name) scopes.Add(name); else permissionsComplete = false;
                }
            }
            if (permissions.Count > 500 || scopes.Count > 500) permissionsComplete = false;
            var registered = local.TryGetValue(appId, out var registration);
            result.Add(await RowAsync(tenant, id, appId, registered ? registration : null,
                principal.TryGetProperty("accountEnabled", out var enabled) && enabled.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? enabled.GetBoolean() : null,
                permissions, scopes, permissionsComplete, ct));
        }
        foreach (var (appId, registration) in local.Where(pair => !provisioned.Contains(pair.Key)))
        {
            if (result.Count >= 1000) { complete = false; break; }
            result.Add(await RowAsync(tenant, Id(registration, "id"), appId, registration, null, [], [],
                principalsComplete && delegatedComplete, ct));
        }
        return new JsonObject { ["observedAt"] = clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            ["complete"] = complete, ["applications"] = result };
    }

    private async Task<JsonObject> RowAsync(Guid tenant, string id, string appId, JsonElement? registration, bool? enabled,
        IEnumerable<string> permissions, IEnumerable<string> scopes, bool permissionsComplete, CancellationToken ct)
    {
        int? ownerCount = null;
        var credentials = new JsonArray();
        var credentialsComplete = true;
        if (registration is { } app)
        {
            var owners = await graph.GetAllPagesAsync(tenant, $"v1.0/applications/{Id(app, "id")}/owners?$select=id&$top=100",
                GraphLimit.Default, ct, 2);
            var ownerIds = new HashSet<Guid>();
            ownerCount = owners.Complete && owners.Items.All(owner => Guid.TryParse(String(owner, "id"), out var ownerId)
                && ownerId != Guid.Empty && ownerIds.Add(ownerId)) ? ownerIds.Count : null;
            foreach (var (field, kind) in new[] { ("keyCredentials", "certificate"), ("passwordCredentials", "secret") })
            {
                if (!app.TryGetProperty(field, out var values) || values.ValueKind != JsonValueKind.Array)
                { credentialsComplete = false; continue; }
                foreach (var credential in values.EnumerateArray())
                {
                    if (credentials.Count >= 100) { credentialsComplete = false; break; }
                    credentials.Add(new JsonObject { ["id"] = Id(credential, "keyId"), ["kind"] = kind,
                        ["expiresAt"] = Date(credential, "endDateTime") });
                }
            }
        }
        return new JsonObject { ["id"] = id, ["appId"] = appId, ["managedLocally"] = registration.HasValue,
            ["enabled"] = enabled, ["ownerCount"] = ownerCount,
            ["applicationPermissions"] = new JsonArray(permissions.Order(StringComparer.Ordinal).Take(500).Select(v => (JsonNode?)JsonValue.Create(v)).ToArray()),
            ["delegatedPermissions"] = new JsonArray(scopes.Order(StringComparer.Ordinal).Take(500).Select(v => (JsonNode?)JsonValue.Create(v)).ToArray()),
            ["credentials"] = credentials, ["credentialsComplete"] = credentialsComplete,
            ["permissionsComplete"] = permissionsComplete };
    }

    private static string? Qualified(JsonElement resource, string? permission) => permission is null || permission.Length > 80
        || !System.Text.RegularExpressions.Regex.IsMatch(permission, @"^[A-Za-z0-9_.-]+$") ? null : Id(resource, "appId") + ":" + permission;
    private static string? String(JsonElement e, string key) => e.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    private static string Id(JsonElement e, string key) => Guid.TryParse(String(e, key), out var id) ? id.ToString("D") : throw new FormatException("Invalid application identity");
    private static string? Date(JsonElement e, string key) => DateTimeOffset.TryParseExact(String(e, key),
        ["yyyy-MM-ddTHH:mm:ssZ", "yyyy-MM-ddTHH:mm:ss.FFFFFFFZ"], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var value)
        ? value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture) : null;
}
