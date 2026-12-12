using System.Text.Json;

namespace Sikkerheit.Host.M365;

public sealed partial class M365Collector
{
    private sealed record RoleGroup(HashSet<Guid> Users, bool Complete);

    private static string? PrincipalType(JsonElement assignment) =>
        assignment.TryGetProperty("principal", out var p) && p.ValueKind == JsonValueKind.Object
        && p.TryGetProperty("@odata.type", out var t) && t.ValueKind == JsonValueKind.String
            ? t.GetString() : null;

    private static bool ReadId(JsonElement row, string property, out Guid id)
    {
        id = default;
        return row.ValueKind == JsonValueKind.Object && row.TryGetProperty(property, out var value)
            && value.ValueKind == JsonValueKind.String && value.TryGetGuid(out id) && id != Guid.Empty;
    }

    // An assignment belongs to a role, but membership belongs to a group. Resolve each group once per run.
    private async Task<Dictionary<Guid, RoleGroup>> ReadRoleGroupsAsync(Guid tenantId,
        IReadOnlyList<JsonElement> assignments, RunState run, CancellationToken ct)
    {
        var groups = new Dictionary<Guid, RoleGroup>();
        var missing = new HashSet<Guid>();
        foreach (var assignment in assignments)
        {
            if (PrincipalType(assignment) != "#microsoft.graph.group" || !ReadId(assignment, "principalId", out var id)
                || groups.ContainsKey(id)) continue;

            var users = new HashSet<Guid>();
            groups[id] = new(users, false);
            try
            {
                var page = await graph.GetAllPagesAsync(tenantId,
                    $"v1.0/groups/{id}/transitiveMembers?$select=id", GraphLimit.Default, ct);
                var complete = page.Complete;
                foreach (var member in page.Items)
                {
                    if (!ReadId(member, "id", out var user) || !member.TryGetProperty("@odata.type", out var type)
                        || type.ValueKind != JsonValueKind.String)
                    {
                        complete = false;
                        continue;
                    }
                    if (type.GetString() == "#microsoft.graph.user") users.Add(user);
                }
                groups[id] = new(users, complete);
            }
            catch (GraphException error) when (error is { Failure: GraphFailure.NotFound, Code: "Request_ResourceNotFound" })
            {
                missing.Add(id);
            }
            catch (GraphException)
            {
                // A refusal or transient error is not evidence of an external group.
            }
        }

        if (missing.Count > 0 && run.UsersComplete && run.Users.Count > 0)
        {
            try
            {
                await ResolveMissingRoleGroupsAsync(tenantId, groups, missing, run.Users.Keys, ct);
            }
            catch (GraphException)
            {
                // Keep direct roles and any successful groups. Missing memberships remain incomplete.
            }
        }
        return groups;
    }

    // A delegated group can appear in roleAssignments without an addressable /groups/{id}.
    // A 404 alone proves nothing. Check the local directory and the reverse membership of every
    // user (including guests and disabled accounts). Never infer membership from a group name.
    private async Task ResolveMissingRoleGroupsAsync(Guid tenantId, Dictionary<Guid, RoleGroup> groups,
        HashSet<Guid> missing, IEnumerable<Guid> users, CancellationToken ct)
    {
        var local = await graph.GetAllPagesAsync(tenantId, "v1.0/groups?$select=id&$top=999", GraphLimit.Default, ct);
        if (!local.Complete) return;
        foreach (var entry in local.Items)
        {
            if (!ReadId(entry, "id", out var id)) return;
            missing.Remove(id); // A local group that could not be read must remain incomplete.
        }
        if (missing.Count == 0) return;

        var members = missing.ToDictionary(id => id, _ => new HashSet<Guid>());
        foreach (var chunk in users.Chunk(GraphLimiter.BatchSize(GraphLimit.Default)))
        {
            var paths = chunk.ToDictionary(id => $"/users/{id}/transitiveMemberOf?$select=id");
            var answers = await graph.BatchGetAsync(tenantId, paths.Keys.ToArray(), GraphLimit.Default, ct);
            if (answers.Count != paths.Count) return;
            foreach (var answer in answers)
            {
                if (answer.Status != 200 || answer.Body.ValueKind != JsonValueKind.Object
                    || !answer.Body.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.Array)
                    return;
                IEnumerable<JsonElement> memberships = value.EnumerateArray();
                if (answer.Body.TryGetProperty("@odata.nextLink", out _))
                {
                    // Use the same origin and pagination guards as the other Graph collections.
                    var pages = await graph.GetAllPagesAsync(tenantId, "v1.0" + answer.Url, GraphLimit.Default, ct);
                    if (!pages.Complete) return;
                    memberships = pages.Items;
                }
                foreach (var membership in memberships)
                {
                    if (!ReadId(membership, "id", out var id)) return;
                    if (members.TryGetValue(id, out var matched)) matched.Add(paths[answer.Url]);
                }
            }
        }

        // Do not commit an empty membership for any group if even one user's data was unavailable.
        foreach (var (id, matched) in members) groups[id] = new(matched, true);
    }
}
