using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.M365;

public sealed partial class M365Collector
{
    private List<JsonObject> BuildObservations(Guid tenantId, CollectorPolicy policy, IReadOnlySet<Guid> previouslyPrivileged,
        RunState run)
    {
        var observedAt = UtcTimeConverterFormat(clock.GetUtcNow());
        var result = new List<JsonObject>();
        var tenantSubject = new JsonObject { ["type"] = "tenant", ["key"] = tenantId.ToString() };
        // Unresolved group members affect only M365-005; incomplete role assignments could hide admins and sync accounts.
        var rolesStatus = run.Modules.GetValueOrDefault("roles");
        var rolesFailure = rolesStatus == "partial" ? (run.RoleAssignmentsComplete ? null : "partial_data") : Reason(rolesStatus);

        foreach (var user in run.Users.Values)
        {
            var subject = new JsonObject { ["type"] = "user", ["key"] = user.Id.ToString(), ["userPrincipalName"] = user.Upn };
            if (policy.ActiveCheckIds.Contains("M365-001"))
            {
                var needs = NeedsMethods(user, policy, run);
                var failure = rolesFailure ?? (needs ? MethodFailure(user.Id, run) : null);
                result.Add(failure is not null
                    ? Unavailable("M365-001", subject, observedAt, failure)
                    : Collected("M365-001", subject, observedAt, new JsonObject
                    {
                        ["accountEnabled"] = user.AccountEnabled, ["userType"] = user.UserType,
                        ["directorySyncAccount"] = run.SyncAccounts.Contains(user.Id),
                        ["methodKinds"] = needs ? MethodArray(run.Methods[user.Id]) : null,
                    }));
            }
            var privileged = run.Privileged.TryGetValue(user.Id, out var roles);
            if (policy.ActiveCheckIds.Contains("M365-002") && (privileged || previouslyPrivileged.Contains(user.Id)))
            {
                // A role may hide in a group whose members could not be read: no false «role removed» (03).
                var failure = rolesFailure ?? (!privileged && run.GroupMembersIncomplete ? "partial_data" : null)
                              ?? MethodFailure(user.Id, run);
                var evidence = new JsonObject
                {
                    ["accountEnabled"] = user.AccountEnabled, ["userType"] = user.UserType,
                    ["roleTemplateIds"] = new JsonArray((privileged ? roles!.Roles.Order() : Enumerable.Empty<string>())
                        .Select(r => (JsonNode)r).ToArray()),
                    ["assignment"] = !privileged ? "none" : roles!.Direct && roles.Group ? "direct_and_group"
                        : roles.Group ? "group" : "direct",
                    ["methodKinds"] = failure is null ? MethodArray(run.Methods[user.Id]) : null,
                };
                // Without the field the activations were not told apart (no Entra ID P2 or unreadable activations).
                if (run.EntraP2 == true && !run.ActivationsUnknown)
                {
                    evidence["temporaryRoleTemplateIds"] = new JsonArray((privileged ? roles!.Temporary.Order() : Enumerable.Empty<string>())
                        .Select(r => (JsonNode)r).ToArray());
                }
                result.Add(failure is not null
                    ? Unavailable("M365-002", subject, observedAt, failure)
                    : Collected("M365-002", subject, observedAt, evidence));
            }
        }

        var licensesFailure = Reason(run.Modules.GetValueOrDefault("licenses"));
        var sdFailure = Reason(run.Modules.GetValueOrDefault("security_defaults"));
        var caStatus = run.Modules.GetValueOrDefault("conditional_access");
        var caFailure = caStatus == "license_missing" ? null : Reason(caStatus);
        var conditionalAccess = caStatus == "license_missing" ? "license_missing" : "available";
        if (policy.ActiveCheckIds.Contains("M365-003"))
        {
            var pumFailure = Reason(run.Modules.GetValueOrDefault("per_user_mfa"));
            var failure = licensesFailure ?? sdFailure ?? caFailure ?? pumFailure;
            result.Add(failure is not null
                ? Unavailable("M365-003", tenantSubject, observedAt, failure)
                : Collected("M365-003", tenantSubject, observedAt, new JsonObject
                {
                    ["securityDefaults"] = run.SecurityDefaults == true ? "enabled" : "disabled",
                    ["conditionalAccess"] = conditionalAccess,
                    ["mfaPolicies"] = (JsonArray)run.MfaPolicies.DeepClone(),
                    ["perUserMfa"] = run.PerUserMfa?.DeepClone(),
                }));
        }
        if (policy.ActiveCheckIds.Contains("M365-004"))
        {
            var failure = licensesFailure ?? sdFailure ?? caFailure;
            result.Add(failure is not null
                ? Unavailable("M365-004", tenantSubject, observedAt, failure)
                : Collected("M365-004", tenantSubject, observedAt, new JsonObject
                {
                    ["securityDefaults"] = run.SecurityDefaults == true ? "enabled" : "disabled",
                    ["conditionalAccess"] = conditionalAccess,
                    ["legacyBlockPolicies"] = (JsonArray)run.LegacyPolicies.DeepClone(),
                }));
        }
        if (policy.ActiveCheckIds.Contains("M365-005"))
        {
            var failure = rolesFailure ?? (run.ActivationsUnknown ? "partial_data" : null);
            var enabledAdmins = run.GlobalAdmins.Where(id => run.Users.TryGetValue(id, out var u) && u.AccountEnabled).Order().ToList();
            var disabledAdmins = run.GlobalAdmins.Where(id => run.Users.TryGetValue(id, out var u) && !u.AccountEnabled).Order().ToList();
            // Roles of the catalog outside the policy, held by enabled users: shown, never counted (03 «Правило M365-005»).
            var uncovered = run.RoleMembers.Where(m => run.Users.TryGetValue(m.Key, out var u) && u.AccountEnabled)
                .SelectMany(m => m.Value).Where(r => !policy.PrivilegedRoleTemplateIds.Contains(r)).Distinct().Order().Take(200).ToList();
            result.Add(failure is not null
                ? Unavailable("M365-005", tenantSubject, observedAt, failure)
                : Collected("M365-005", tenantSubject, observedAt, new JsonObject
                {
                    ["globalAdminUserIds"] = new JsonArray(enabledAdmins.Select(i => (JsonNode)i.ToString()).ToArray()),
                    ["disabledGlobalAdminUserIds"] = new JsonArray(disabledAdmins.Select(i => (JsonNode)i.ToString()).ToArray()),
                    ["unresolvedGroupAssignments"] = run.UnresolvedGroups,
                    ["uncoveredRoleTemplateIds"] = new JsonArray(uncovered.Select(r => (JsonNode)r).ToArray()),
                }));
        }
        if (policy.ActiveCheckIds.Contains("M365-006"))
        {
            var failure = Reason(run.Modules.GetValueOrDefault("authorization_policy"));
            result.Add(failure is not null || run.GrantPolicies is null
                ? Unavailable("M365-006", tenantSubject, observedAt, failure ?? "partial_data")
                : Collected("M365-006", tenantSubject, observedAt, new JsonObject
                {
                    ["permissionGrantPolicies"] = (JsonArray)run.GrantPolicies.DeepClone(),
                }));
        }

        // Every observation passes the allowlist schema; one outside it is kept as unavailable/partial_data.
        for (var i = 0; i < result.Count; i++)
        {
            using var document = JsonDocument.Parse(result[i].ToJsonString());
            if (schemas.ValidateStandalone("graph-observation.schema.json", document.RootElement).Count > 0)
            {
                var checkId = result[i]["checkId"]!.GetValue<string>();
                result[i] = Unavailable(checkId, result[i]["subject"]!.DeepClone().AsObject(), observedAt, "partial_data");
                run.Modules[ModuleOf(checkId)] = "partial";
            }
        }
        return result;
    }

    private static string ModuleOf(string checkId) => checkId switch
    {
        "M365-001" or "M365-002" => "auth_methods",
        "M365-003" or "M365-004" => "conditional_access",
        "M365-005" => "roles",
        _ => "authorization_policy",
    };

    private static string? MethodFailure(Guid user, RunState run) =>
        run.MethodFailures.TryGetValue(user, out var failure) ? failure
        : run.Methods.ContainsKey(user) ? null
        : Reason(run.Modules.GetValueOrDefault("auth_methods")) ?? "temporary_error";

    private static JsonArray MethodArray(List<string> kinds) => new(kinds.Select(k => (JsonNode)k).ToArray());

    /// <summary>Module status → observation reason (03): permission_missing → permission_denied, partial → partial_data.</summary>
    private static string? Reason(string? status) => status switch
    {
        null => "temporary_error",
        "available" or "skipped" => null,
        "permission_missing" => "permission_denied",
        "license_missing" => "license_missing",
        "partial" => "partial_data",
        _ => "temporary_error",
    };

    private static string Status(GraphException error) => error.Failure switch
    {
        GraphFailure.Forbidden => "permission_missing",
        _ => "temporary_error",
    };

    private static JsonObject Collected(string checkId, JsonObject subject, string observedAt, JsonObject evidence) => new()
    {
        ["checkId"] = checkId, ["collectorVersion"] = CollectorVersion, ["subject"] = subject.DeepClone(),
        ["observedAt"] = observedAt, ["collectionStatus"] = "collected", ["evidence"] = evidence,
    };

    private static JsonObject Unavailable(string checkId, JsonObject subject, string observedAt, string reason) => new()
    {
        ["checkId"] = checkId, ["collectorVersion"] = CollectorVersion, ["subject"] = subject.DeepClone(),
        ["observedAt"] = observedAt, ["collectionStatus"] = "unavailable", ["reasonCode"] = reason,
    };

    public const string CollectorVersion = "1.0.0";

    private static string UtcTimeConverterFormat(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFF'Z'", CultureInfo.InvariantCulture);

    /// <summary>
    /// A risk condition is set when it is a non-empty array or, like insiderRiskLevels, a flags string other than «none»;
    /// any other shape is unknown (null), so the policy cannot look unconditional (F02).
    /// </summary>
    private static bool? RiskLevels(JsonElement conditions, string name)
    {
        if (!conditions.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return false;
        }
        return value.ValueKind switch
        {
            JsonValueKind.Array => value.GetArrayLength() > 0,
            JsonValueKind.String => !string.IsNullOrWhiteSpace(value.GetString())
                                    && !string.Equals(value.GetString(), "none", StringComparison.OrdinalIgnoreCase),
            _ => null,
        };
    }

    private static List<string> Strings(JsonElement array) =>
        array.ValueKind == JsonValueKind.Array
            ? array.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList()
            : [];

    /// <summary>Control characters, &lt; and &gt; in Graph strings are replaced by U+FFFD (03).</summary>
    public static string? Clean(string? value)
    {
        if (value is null)
        {
            return null;
        }
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            builder.Append(char.IsControl(c) || c is '<' or '>' || (c >= '\u200B' && c <= '\u200F')
                           || (c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069') ? '\uFFFD' : c);
        }
        return builder.ToString();
    }
}
