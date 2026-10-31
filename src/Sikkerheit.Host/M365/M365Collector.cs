using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.M365;

/// <summary>Policy inputs the collector needs (05 «Политика клиента»).</summary>
public sealed record CollectorPolicy(
    IReadOnlySet<Guid> ExcludedUserIds, IReadOnlySet<string> PrivilegedRoleTemplateIds, IReadOnlySet<string> ActiveCheckIds,
    bool DeviceAlternativeAccepted = false, bool TrustedLocationsExclusionAccepted = false)
{
    public static CollectorPolicy From(JsonElement configuration)
    {
        var excluded = configuration.GetProperty("m365").GetProperty("excludedUserIds").EnumerateArray()
            .Select(e => Guid.Parse(e.GetString()!)).ToHashSet();
        var roles = configuration.GetProperty("checks").GetProperty("M365-002").GetProperty("parameters")
            .GetProperty("privilegedRoleTemplateIds").EnumerateArray().Select(e => e.GetString()!.ToLowerInvariant()).ToHashSet();
        var active = configuration.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()!).ToHashSet();
        var mfa = configuration.GetProperty("checks").GetProperty("M365-003").GetProperty("parameters");
        return new CollectorPolicy(excluded, roles, active, mfa.GetProperty("deviceAlternativeAccepted").GetBoolean(),
            mfa.GetProperty("trustedLocationsExclusionAccepted").GetBoolean());
    }
}

public sealed record CollectorOptions
{
    /// <summary>Per-user MFA via Graph beta (H-MFA1); when off the module is skipped and M365-003 cannot use it.</summary>
    public bool PerUserMfa { get; init; } = true;

    /// <summary>Privileged users simulated through Conditional Access What If per collection; 0 turns the simulation off.</summary>
    public int WhatIfPrivilegedUsers { get; init; }

    /// <summary>M365-007 and AuditLog.Read.All are deferred (owner decision after the external review).</summary>
    public bool SignInActivity { get; init; }

    public TimeSpan RunTimeout { get; init; } = TimeSpan.FromMinutes(30);
}

/// <summary>Result of one collection run before evaluation.</summary>
public sealed record CollectionOutcome(
    string State, string? FailureCode, bool? EntraP1, bool UsersComplete, string? TenantDisplayName, string? PrimaryDomain,
    IReadOnlyDictionary<string, string> Modules, IReadOnlyList<JsonObject> Observations, IReadOnlyList<Guid> PrivilegedUserIds,
    IReadOnlyList<Guid> SeenUserIds)
{
    public static CollectionOutcome Failed(string failureCode) => new("failed", failureCode, null, false, null, null,
        Catalog.GraphModules.ToDictionary(m => m, _ => "temporary_error"), [], [], []);
}

/// <summary>
/// Collects one tenant (02 «Сбор данных Microsoft 365», 03 «Возможности подключения»): module statuses, observations
/// by the allowlist schema, failed/partial/completed state. It reads only; it never changes the tenant.
/// </summary>
public sealed partial class M365Collector(GraphClient graph, ContractSchemas schemas, CollectorOptions options, TimeProvider clock,
    CloudExtensionCollector? extensions = null)
{
    private const string GlobalAdministrator = "62e90394-69f5-4237-9190-012177145e10";
    private const string P2Plan = "eec0eb4f-6444-4f95-aba0-50c24d67f998";
    private static readonly string[] P1Plans = ["41781fb2-bc02-4b7c-bd55-b576c07bb09d", P2Plan];

    private static readonly Dictionary<string, string> MethodTypes = new(StringComparer.Ordinal)
    {
        ["#microsoft.graph.microsoftAuthenticatorAuthenticationMethod"] = "microsoft_authenticator",
        ["#microsoft.graph.fido2AuthenticationMethod"] = "fido2",
        ["#microsoft.graph.windowsHelloForBusinessAuthenticationMethod"] = "windows_hello_for_business",
        ["#microsoft.graph.platformCredentialAuthenticationMethod"] = "platform_credential",
        ["#microsoft.graph.softwareOathAuthenticationMethod"] = "software_oath",
        ["#microsoft.graph.hardwareOathAuthenticationMethod"] = "hardware_oath",
        ["#microsoft.graph.phoneAuthenticationMethod"] = "phone",
        ["#microsoft.graph.externalAuthenticationMethod"] = "external",
        ["#microsoft.graph.emailAuthenticationMethod"] = "email",
        ["#microsoft.graph.temporaryAccessPassAuthenticationMethod"] = "temporary_access_pass",
        ["#microsoft.graph.passwordAuthenticationMethod"] = "password",
        ["#microsoft.graph.qrCodePinAuthenticationMethod"] = "qr_code_pin",
    };

    public async Task<CollectionOutcome> CollectAsync(Guid tenantId, CollectorPolicy policy,
        IReadOnlySet<Guid> previouslyPrivileged, Func<CollectionProgress, CancellationToken, Task>? progress,
        CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(options.RunTimeout);
        var run = new RunState(clock.GetUtcNow());
        // The progress of the run before each module, with the modules finished so far (05 «Подключение M365 и сбор»).
        Task Step(string module) => progress is null
            ? Task.CompletedTask
            : progress(new CollectionProgress(CollectionProgress.Collecting, module, new Dictionary<string, string>(run.Modules)),
                deadline.Token);
        try
        {
            await Step("tenant");
            await CollectTenantAsync(tenantId, run, deadline.Token);
            await Step("users");
            await CollectUsersAsync(tenantId, run, deadline.Token);
        }
        catch (GraphTokenException error)
        {
            return CollectionOutcome.Failed(error.FailureCode);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return CollectionOutcome.Failed("run_timeout");
        }
        catch (TenantMismatchException)
        {
            return CollectionOutcome.Failed("tenant_mismatch");
        }
        catch (GraphException)
        {
            return CollectionOutcome.Failed("temporary_error");
        }

        try
        {
            await Step("licenses");
            await CollectLicensesAsync(tenantId, run, deadline.Token);
            await Step("roles");
            await CollectRolesAsync(tenantId, policy, run, deadline.Token);
            await Step("auth_methods");
            await CollectMethodsAsync(tenantId, policy, previouslyPrivileged, run, deadline.Token);
            await Step("security_defaults");
            await CollectSecurityDefaultsAsync(tenantId, run, deadline.Token);
            await Step("conditional_access");
            await CollectConditionalAccessAsync(tenantId, policy, run, deadline.Token);
            await Step("authorization_policy");
            await CollectAuthorizationPolicyAsync(tenantId, run, deadline.Token);
            await Step("per_user_mfa");
            await CollectPerUserMfaAsync(tenantId, policy, run, deadline.Token);
            await CollectWhatIfAsync(tenantId, policy, run, deadline.Token);
        }
        catch (GraphTokenException error)
        {
            return CollectionOutcome.Failed(error.FailureCode);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Timeout after users were read: unfinished modules are temporary_error, the run is partial.
            foreach (var module in Catalog.GraphModules.Where(m => !run.Modules.ContainsKey(m)))
            {
                run.Modules[module] = "temporary_error";
            }
        }
        run.Modules.TryAdd("sign_in_activity", "skipped");
        run.Modules.TryAdd("per_user_mfa", "skipped");

        var observations = BuildObservations(tenantId, policy, previouslyPrivileged, run);
        try
        {
            if (extensions is not null)
            {
                var extra = await extensions.CollectAsync(tenantId, policy.ActiveCheckIds, Step, deadline.Token);
                observations.AddRange(extra.Observations);
                foreach (var (module, status) in extra.Modules) run.Modules[module] = status;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            foreach (var (id, module) in CloudExtensionCollector.Checks.Where(pair => policy.ActiveCheckIds.Contains(pair.Key)))
            {
                run.Modules[module] = "temporary_error";
                observations.Add(Unavailable(id, new JsonObject { ["type"] = "tenant", ["key"] = tenantId.ToString() },
                    UtcTimeConverterFormat(clock.GetUtcNow()), "temporary_error"));
            }
        }
        foreach (var module in Catalog.GraphModules) run.Modules.TryAdd(module, "skipped");
        var complete = run.Modules.Values.All(s => s is "available" or "license_missing" or "skipped");
        return new CollectionOutcome(complete ? "completed" : "partial", null, run.EntraP1, run.UsersComplete,
            run.DisplayName, run.PrimaryDomain, run.Modules, observations,
            run.Privileged.Keys.ToList(), run.Users.Keys.ToList());
    }

    private sealed class TenantMismatchException : Exception;

    private sealed class UserRecord
    {
        public Guid Id { get; init; }
        public string Upn { get; init; } = "";
        public bool AccountEnabled { get; init; }
        public string? UserType { get; init; }
        public string? CreatedAt { get; init; }
    }

    private sealed class RunState(DateTimeOffset started)
    {
        public DateTimeOffset Started { get; } = started;
        public Dictionary<string, string> Modules { get; } = new(StringComparer.Ordinal);
        public string? DisplayName { get; set; }
        public string? PrimaryDomain { get; set; }
        public bool? EntraP1 { get; set; }
        public bool? EntraP2 { get; set; }

        /// <summary>PIM activations could not be read: the global administrator count is not reliable (M365-005).</summary>
        public bool ActivationsUnknown { get; set; }
        public bool UsersComplete { get; set; }
        public Dictionary<Guid, UserRecord> Users { get; } = [];
        public HashSet<Guid> SyncAccounts { get; } = [];
        public Dictionary<Guid, PrivilegedRoles> Privileged { get; } = [];

        /// <summary>Members of some group with a role could not be read: a missing role is not proof of its removal.</summary>
        public bool GroupMembersIncomplete { get; set; }
        public HashSet<Guid> GlobalAdmins { get; } = [];
        public int UnresolvedGroups { get; set; }
        public bool RoleAssignmentsComplete { get; set; } = true;
        public Dictionary<Guid, List<string>> Methods { get; } = [];
        public Dictionary<Guid, string> MethodFailures { get; } = [];
        public bool? SecurityDefaults { get; set; }
        public JsonArray MfaPolicies { get; } = [];
        public Dictionary<Guid, bool?> IncludedGroupEmpty { get; } = [];
        public JsonArray LegacyPolicies { get; } = [];
        public JsonArray? GrantPolicies { get; set; }
        public JsonObject? PerUserMfa { get; set; }
        public Dictionary<Guid, string> PerUserStates { get; } = [];
        public JsonObject? WhatIf { get; set; }
        public Dictionary<Guid, HashSet<string>> RoleMembers { get; } = [];
    }

    /// <summary>Roles of privileged role templates of one user: standing assignments and PIM activations apart (03).</summary>
    private sealed class PrivilegedRoles
    {
        public HashSet<string> Roles { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Standing { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Activated { get; } = new(StringComparer.Ordinal);
        public bool Direct { get; set; }
        public bool Group { get; set; }

        /// <summary>Roles that act only as an activation (no standing assignment of the same role).</summary>
        public IEnumerable<string> Temporary => Activated.Except(Standing);
    }

    private async Task CollectTenantAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        var body = await graph.GetAsync(tenantId, "v1.0/organization?$select=id,displayName,verifiedDomains", GraphLimit.Default, ct);
        var organization = body.GetProperty("value").EnumerateArray().FirstOrDefault();
        if (organization.ValueKind != JsonValueKind.Object
            || !Guid.TryParse(organization.GetProperty("id").GetString(), out var id) || id != tenantId)
        {
            throw new TenantMismatchException();
        }
        run.DisplayName = Clean(organization.TryGetProperty("displayName", out var name) ? name.GetString() : null);
        if (organization.TryGetProperty("verifiedDomains", out var domains))
        {
            run.PrimaryDomain = Clean(domains.EnumerateArray()
                .FirstOrDefault(d => d.TryGetProperty("isDefault", out var isDefault) && isDefault.GetBoolean())
                .TryGetProperty("name", out var domain) ? domain.GetString() : null);
        }
        run.Modules["tenant"] = "available";
    }

    private async Task CollectUsersAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        var pages = await graph.GetAllPagesAsync(tenantId,
            "v1.0/users?$select=id,userPrincipalName,accountEnabled,userType,createdDateTime&$top=999", GraphLimit.Default, ct);
        var complete = pages.Complete;
        foreach (var user in pages.Items)
        {
            if (!user.TryGetProperty("id", out var id) || !Guid.TryParse(id.GetString(), out var userId)
                || !user.TryGetProperty("accountEnabled", out var enabled) || enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !user.TryGetProperty("userPrincipalName", out var upn) || upn.ValueKind != JsonValueKind.String)
            {
                complete = false; // 200 without a required property is not a complete answer.
                continue;
            }
            run.Users[userId] = new UserRecord
            {
                Id = userId, Upn = Clean(upn.GetString())!, AccountEnabled = enabled.GetBoolean(),
                UserType = user.TryGetProperty("userType", out var type) && type.ValueKind == JsonValueKind.String ? type.GetString() : null,
                CreatedAt = user.TryGetProperty("createdDateTime", out var created) && created.ValueKind == JsonValueKind.String
                    ? created.GetString() : null,
            };
        }
        run.UsersComplete = complete;
        run.Modules["users"] = complete ? "available" : "partial";
    }

    private async Task CollectLicensesAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        try
        {
            var body = await graph.GetAsync(tenantId, "v1.0/subscribedSkus?$select=capabilityStatus,servicePlans", GraphLimit.Default, ct);
            bool Has(params string[] plansWanted) => body.GetProperty("value").EnumerateArray().Any(sku =>
                sku.TryGetProperty("capabilityStatus", out var status) && status.GetString() is "Enabled" or "Warning"
                && sku.TryGetProperty("servicePlans", out var plans)
                && plans.EnumerateArray().Any(p => p.TryGetProperty("servicePlanId", out var plan)
                                                   && plansWanted.Contains(plan.GetString(), StringComparer.OrdinalIgnoreCase)));
            run.EntraP1 = Has(P1Plans);
            run.EntraP2 = Has(P2Plan);
            run.Modules["licenses"] = "available";
        }
        catch (GraphException error)
        {
            run.Modules["licenses"] = Status(error);
        }
    }

    private async Task CollectRolesAsync(Guid tenantId, CollectorPolicy policy, RunState run, CancellationToken ct)
    {
        try
        {
            var assignments = await graph.GetAllPagesAsync(tenantId,
                "v1.0/roleManagement/directory/roleAssignments?$select=id,principalId,roleDefinitionId,directoryScopeId&$expand=principal($select=id)",
                GraphLimit.Default, ct);
            var partial = !assignments.Complete;
            run.RoleAssignmentsComplete = assignments.Complete;
            var activations = await ActivationsAsync(tenantId, run, ct);
            partial |= run.ActivationsUnknown;
            foreach (var assignment in assignments.Items)
            {
                var role = assignment.GetProperty("roleDefinitionId").GetString()!.ToLowerInvariant();
                var activated = assignment.TryGetProperty("id", out var assignmentId) && assignmentId.ValueKind == JsonValueKind.String
                                && activations.Contains(assignmentId.GetString()!);
                if (!Guid.TryParse(assignment.GetProperty("principalId").GetString(), out var principal))
                {
                    partial = true;
                    run.RoleAssignmentsComplete = false;
                    continue;
                }
                var type = assignment.TryGetProperty("principal", out var p) && p.TryGetProperty("@odata.type", out var t)
                    ? t.GetString() : null;
                IEnumerable<Guid> members;
                bool viaGroup;
                if (type == "#microsoft.graph.group")
                {
                    viaGroup = true;
                    try
                    {
                        var groupMembers = await graph.GetAllPagesAsync(tenantId,
                            $"v1.0/groups/{principal}/transitiveMembers?$select=id", GraphLimit.Default, ct);
                        members = groupMembers.Items
                            .Where(m => m.TryGetProperty("@odata.type", out var mt) && mt.GetString() == "#microsoft.graph.user")
                            .Select(m => Guid.Parse(m.GetProperty("id").GetString()!)).ToList();
                        if (!groupMembers.Complete)
                        {
                            partial = true;
                            run.GroupMembersIncomplete = true;
                            if (role == GlobalAdministrator)
                            {
                                run.UnresolvedGroups++;
                            }
                        }
                    }
                    catch (GraphException)
                    {
                        partial = true;
                        run.GroupMembersIncomplete = true;
                        if (role == GlobalAdministrator)
                        {
                            run.UnresolvedGroups++;
                        }
                        continue;
                    }
                }
                else if (type is null or "#microsoft.graph.user")
                {
                    viaGroup = false;
                    members = [principal];
                }
                else
                {
                    continue; // Service principals are not counted.
                }
                foreach (var member in members)
                {
                    if (!run.RoleMembers.TryGetValue(member, out var roles))
                    {
                        roles = new HashSet<string>(StringComparer.Ordinal);
                        run.RoleMembers[member] = roles;
                    }
                    roles.Add(role);
                    if (role == Catalog.DirectorySyncRole)
                    {
                        run.SyncAccounts.Add(member);
                    }
                    // A PIM activation counts for M365-002 as its own kind of assignment, never for M365-005 (03).
                    if (role == GlobalAdministrator && !activated)
                    {
                        run.GlobalAdmins.Add(member);
                    }
                    if (policy.PrivilegedRoleTemplateIds.Contains(role))
                    {
                        if (!run.Privileged.TryGetValue(member, out var entry))
                        {
                            entry = new PrivilegedRoles();
                            run.Privileged[member] = entry;
                        }
                        entry.Roles.Add(role);
                        (activated ? entry.Activated : entry.Standing).Add(role);
                        entry.Direct |= !viaGroup;
                        entry.Group |= viaGroup;
                    }
                }
            }
            run.Modules["roles"] = partial ? "partial" : "available";
        }
        catch (GraphException error)
        {
            run.Modules["roles"] = Status(error);
        }
    }

    /// <summary>
    /// With Entra ID P2 the active assignments that exist only as a PIM activation (assignmentType=Activated) are read from
    /// roleAssignmentScheduleInstances: roleAssignmentOriginId names the assignment (02 «Сбор данных Microsoft 365», 03).
    /// </summary>
    private async Task<HashSet<string>> ActivationsAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        var activated = new HashSet<string>(StringComparer.Ordinal);
        if (run.EntraP2 != true)
        {
            return activated;
        }
        try
        {
            var instances = await graph.GetAllPagesAsync(tenantId,
                "v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$filter=assignmentType%20eq%20'Activated'"
                + "&$select=roleAssignmentOriginId,assignmentType", GraphLimit.Default, ct);
            foreach (var instance in instances.Items)
            {
                if (instance.TryGetProperty("roleAssignmentOriginId", out var origin) && origin.ValueKind == JsonValueKind.String)
                {
                    activated.Add(origin.GetString()!);
                }
                else
                {
                    run.ActivationsUnknown = true;
                }
            }
            run.ActivationsUnknown |= !instances.Complete;
        }
        catch (GraphException)
        {
            run.ActivationsUnknown = true;
        }
        return activated;
    }

    private async Task CollectMethodsAsync(Guid tenantId, CollectorPolicy policy, IReadOnlySet<Guid> previouslyPrivileged,
        RunState run, CancellationToken ct)
    {
        var targets = run.Users.Values.Where(u => NeedsMethods(u, policy, run) || run.Privileged.ContainsKey(u.Id)
                                                  || previouslyPrivileged.Contains(u.Id))
            .Select(u => u.Id).ToList();
        if (targets.Count == 0)
        {
            run.Modules["auth_methods"] = "available";
            return;
        }
        // Users whose methods were read longest ago go first in later runs; within one run the order is stable.
        var answers = await graph.BatchGetAsync(tenantId,
            targets.Select(id => $"/users/{id}/authentication/methods").ToList(), GraphLimit.AuthMethods, ct);
        var forbidden = 0;
        var failed = 0;
        foreach (var answer in answers)
        {
            var id = Guid.Parse(answer.Url.Split('/')[2]);
            if (answer.Status == 200 && answer.Body.ValueKind == JsonValueKind.Object
                && answer.Body.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array)
            {
                if (value.EnumerateArray().Any(m => m.ValueKind != JsonValueKind.Object
                        || !m.TryGetProperty("@odata.type", out var type) || type.ValueKind != JsonValueKind.String))
                {
                    // 200 without a required property is not a complete answer (03): the user's methods are unknown.
                    failed++;
                    run.MethodFailures[id] = "partial_data";
                    continue;
                }
                run.Methods[id] = value.EnumerateArray()
                    .Select(m => m.GetProperty("@odata.type").GetString()!)
                    .Select(type => MethodTypes.TryGetValue(type, out var kind) ? kind : "other")
                    .Distinct().OrderBy(k => Catalog.MethodKinds.ToList().IndexOf(k)).ToList();
            }
            else if (answer.Status == 403)
            {
                forbidden++;
                run.MethodFailures[id] = "permission_denied";
            }
            else
            {
                failed++;
                run.MethodFailures[id] = "temporary_error";
            }
        }
        run.Modules["auth_methods"] = forbidden == answers.Count ? "permission_missing"
            : forbidden + failed > 0 ? "partial" : "available";
    }

    private async Task CollectSecurityDefaultsAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        try
        {
            var body = await graph.GetAsync(tenantId, "v1.0/policies/identitySecurityDefaultsEnforcementPolicy", GraphLimit.Default, ct);
            if (body.TryGetProperty("isEnabled", out var enabled) && enabled.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                run.SecurityDefaults = enabled.GetBoolean();
                run.Modules["security_defaults"] = "available";
            }
            else
            {
                run.Modules["security_defaults"] = "partial";
            }
        }
        catch (GraphException error)
        {
            run.Modules["security_defaults"] = Status(error);
        }
    }

    private async Task CollectAuthorizationPolicyAsync(Guid tenantId, RunState run, CancellationToken ct)
    {
        try
        {
            var body = await graph.GetAsync(tenantId, "v1.0/policies/authorizationPolicy", GraphLimit.Default, ct);
            var policyBody = body.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array
                ? value.EnumerateArray().FirstOrDefault() : body;
            if (!policyBody.TryGetProperty("defaultUserRolePermissions", out var permissions)
                || !permissions.TryGetProperty("permissionGrantPoliciesAssigned", out var assigned))
            {
                run.Modules["authorization_policy"] = "partial";
                return;
            }
            const string prefix = "ManagePermissionGrantsForSelf.";
            run.GrantPolicies = new JsonArray(Strings(assigned)
                .Where(p => p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(p => (JsonNode)(prefix + p[prefix.Length..]))
                .ToArray());
            run.Modules["authorization_policy"] = "available";
        }
        catch (GraphException error)
        {
            run.Modules["authorization_policy"] = Status(error);
        }
    }

    private async Task CollectPerUserMfaAsync(Guid tenantId, CollectorPolicy policy, RunState run, CancellationToken ct)
    {
        var needed = run.SecurityDefaults != true && !HasUnconditionalPolicy(run, policy);
        if (!options.PerUserMfa || !needed)
        {
            run.Modules["per_user_mfa"] = "skipped";
            return;
        }
        var users = run.Users.Values.Where(u => NeedsMethods(u, policy, run)).Select(u => u.Id).ToList();
        int enforced = 0, notRequired = 0, enabled = 0, unknown = 0, forbidden = 0, failed = 0;
        foreach (var user in users)
        {
            try
            {
                var body = await graph.GetAsync(tenantId, $"beta/users/{user}/authentication/requirements", GraphLimit.AuthMethods, ct);
                switch (body.TryGetProperty("perUserMfaState", out var state) ? state.GetString() : null)
                {
                    case "enforced":
                        enforced++;
                        run.PerUserStates[user] = "enforced";
                        break;
                    case "disabled":
                        notRequired++;
                        run.PerUserStates[user] = "disabled";
                        break;
                    case "enabled":
                        // Not proof of enforcement until SP-01 confirms it; the rule gives unknown (03, F01).
                        enabled++;
                        run.PerUserStates[user] = "enabled";
                        break;
                    default:
                        unknown++;
                        break;
                }
            }
            catch (GraphException error)
            {
                if (error.Failure == GraphFailure.Forbidden)
                {
                    forbidden++;
                }
                else
                {
                    failed++;
                }
            }
        }
        if (users.Count > 0 && forbidden == users.Count)
        {
            run.Modules["per_user_mfa"] = "permission_missing";
            return;
        }
        if (forbidden + failed > 0)
        {
            run.Modules["per_user_mfa"] = "partial";
            return;
        }
        run.PerUserMfa = new JsonObject
        {
            ["required"] = enforced, ["notRequired"] = notRequired, ["unknown"] = unknown, ["enabled"] = enabled,
        };
        run.Modules["per_user_mfa"] = "available";
    }

    /// <summary>The criterion of the rule itself (03 «Правило M365-003»): per-user MFA is skipped only when M365-003 passes.</summary>
    private static bool HasUnconditionalPolicy(RunState run, CollectorPolicy policy) =>
        run.Modules.GetValueOrDefault("conditional_access") == "available"
        && run.MfaPolicies.Any(p =>
        {
            using var document = JsonDocument.Parse(p!.ToJsonString());
            return Assessment.M365Rules.IsUnconditional(document.RootElement, policy.DeviceAlternativeAccepted,
                policy.TrustedLocationsExclusionAccepted);
        });

    private static bool NeedsMethods(UserRecord user, CollectorPolicy policy, RunState run) =>
        user.AccountEnabled && (user.UserType ?? "Member") == "Member" && !policy.ExcludedUserIds.Contains(user.Id)
        && !run.SyncAccounts.Contains(user.Id);

}
