// Standalone diagnostic: exact company tenant, GET-only Graph allowlist, no database/service startup.
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

try
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
    var reader = new FocusedRead(deadline.Token);
    await reader.Execute();
    return 0;
}
catch (GraphTokenException e) { Console.Error.WriteLine("token_" + e.FailureCode); return 1; }
catch (Exception e) { Console.Error.WriteLine("focused_read_stopped_" + e.GetType().Name); return 1; }

sealed class FocusedRead(CancellationToken ct)
{
    private const string Tenant = "0d1a85ad-8071-4d43-bd29-602cebf92fe4";
    private const string Client = "ac9d372d-12db-45bc-af5b-c843e578c87d";
    private readonly string[] targets = ["008e3ab0-991d-4745-b38e-a1cb38e13efc", "273602b8-406b-4f42-b56f-f4075c7c949c",
        "59255858-5e50-443d-8c82-83dcf1d82498", "88dd1470-c1b9-481a-9f60-1fd3f0d46ddf", "ff961c9f-3508-45aa-9660-cecb2099778d"];
    private readonly string[] policyIds = ["0e3b956a-c31d-4fea-9b45-1cadd92b8a0c", "bb644252-5d13-44db-ae32-6bb455e85be7", "16205996-a0e3-4d9a-ba94-0d4d3bc1bcea"];
    private readonly HttpClient http = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(40) };
    private readonly JsonArray requests = [];
    private readonly Dictionary<string, JsonNode?> users = [];
    private readonly Dictionary<string, JsonNode?> groups = [];
    private readonly Dictionary<string, JsonNode?> memberships = [];
    private readonly Dictionary<string, JsonNode?> assignments = [];
    private readonly Dictionary<string, JsonNode?> managers = [];
    private readonly Dictionary<string, JsonNode?> methods = [];
    private string token = "";
    private int calls;

    private static string Id(string value) => Guid.TryParse(value, out var id) ? id.ToString() : throw new InvalidOperationException("invalid_id");
    private static string[] Strings(JsonNode? value) => value is JsonArray a ? a.Select(x => x!.GetValue<string>()).ToArray() : [];
    private static JsonArray Items(JsonNode? value) => value?["value"]?.AsArray() ?? [];
    private async Task<JsonNode?> Get(string path, bool beta = false)
    {
        var prefix = beta ? "/beta/" : "/v1.0/";
        var uri = new Uri("https://graph.microsoft.com" + prefix + path);
        if (uri.Host != "graph.microsoft.com" || !uri.IsDefaultPort || uri.UserInfo.Length != 0) throw new InvalidOperationException("origin");
        var p = uri.AbsolutePath;
        if (!(p == "/v1.0/organization" || p == "/v1.0/identity/conditionalAccess/policies" || p.StartsWith("/v1.0/identity/conditionalAccess/policies/", StringComparison.Ordinal)
            || p.StartsWith("/v1.0/users/", StringComparison.Ordinal) || p.StartsWith("/v1.0/groups/", StringComparison.Ordinal)
            || p == "/v1.0/roleManagement/directory/roleDefinitions" || p == "/v1.0/roleManagement/directory/roleAssignments"
            || p == "/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/X509Certificate"
            || (beta && p.StartsWith("/beta/users/", StringComparison.Ordinal)
                && (p.EndsWith("/authentication/requirements", StringComparison.Ordinal) || p.EndsWith("/authentication/hardwareOathMethods", StringComparison.Ordinal)))))
            throw new InvalidOperationException("path");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (++calls > 120) throw new InvalidOperationException("request_budget");
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            requests.Add(new JsonObject { ["path"] = path, ["status"] = (int)response.StatusCode, ["at"] = DateTimeOffset.UtcNow.ToString("O") });
            if ((int)response.StatusCode is 429 or 503 && attempt < 2)
            {
                var pause = response.Headers.RetryAfter?.Delta ?? (response.Headers.RetryAfter?.Date - DateTimeOffset.UtcNow) ?? TimeSpan.FromSeconds(5);
                if (pause > TimeSpan.FromSeconds(60)) throw new InvalidOperationException("retry_after_exceeds_budget");
                await Task.Delay(pause > TimeSpan.Zero ? pause : TimeSpan.FromSeconds(1), ct); continue;
            }
            if (!response.IsSuccessStatusCode) return new JsonObject { ["readStatus"] = (int)response.StatusCode };
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var buffer = new MemoryStream();
            var bytes = new byte[8192]; int n;
            while ((n = await stream.ReadAsync(bytes, ct)) > 0) { if (buffer.Length + n > 2_000_000) throw new InvalidOperationException("response_bound"); buffer.Write(bytes, 0, n); }
            var result = JsonNode.Parse(buffer.ToArray());
            if (result is JsonObject obj && obj["@odata.nextLink"] is { } link)
            {
                var next = new Uri(link.GetValue<string>());
                if (next.Scheme != "https" || next.Host != uri.Host || !next.IsDefaultPort || next.UserInfo.Length != 0
                    || next.AbsolutePath != uri.AbsolutePath) throw new InvalidOperationException("pagination_origin");
                var tail = await Get(next.PathAndQuery[prefix.Length..], beta);
                if (tail?["readStatus"] is not null) throw new InvalidOperationException("pagination_incomplete");
                foreach (var item in Items(tail)) Items(obj).Add(item?.DeepClone());
                if (Items(obj).Count > 2000) throw new InvalidOperationException("pagination_bound");
                obj.Remove("@odata.nextLink");
            }
            return result;
        }
        throw new InvalidOperationException("retry_budget");
    }
    private async Task ReadUser(string rawId)
    {
        var id = Id(rawId); if (users.ContainsKey(id)) return;
        if (users.Count >= 30) throw new InvalidOperationException("user_budget");
        users[id] = await Get($"users/{id}?$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,creationType,jobTitle,department,companyName,onPremisesSyncEnabled,assignedLicenses");
    }
    private async Task ReadGroup(string rawId)
    {
        var id = Id(rawId); if (groups.ContainsKey(id)) return;
        if (groups.Count >= 20) throw new InvalidOperationException("group_budget");
        var metadata = await Get($"groups/{id}?$select=id,displayName,description,groupTypes,securityEnabled,mailEnabled,isAssignableToRole");
        var members = await Get($"groups/{id}/transitiveMembers?$select=id,displayName");
        groups[id] = new JsonObject { ["metadata"] = metadata, ["members"] = members };
    }
    public async Task Execute()
    {
        var assertion = new FileClientAssertion(Client, "/run/focused/graph.pfx", "/run/focused/graph.password", TimeProvider.System);
        token = await new AssertionGraphTokenProvider(Client, assertion).GetTokenAsync(Guid.Parse(Tenant), ct);
        var organization = Items(await Get("organization?$select=id"));
        if (organization.Count != 1 || organization[0]?["id"]?.GetValue<string>() != Tenant) throw new InvalidOperationException("tenant_mismatch");
        var policies = new JsonArray();
        foreach (var id in policyIds)
        {
            var policy = await Get("identity/conditionalAccess/policies/" + id);
            if (policy?["id"]?.GetValue<string>() != id) throw new InvalidOperationException("policy_unavailable");
            policies.Add(policy);
            var u = policy["conditions"]?["users"];
            foreach (var uid in Strings(u?["excludeUsers"])) await ReadUser(uid);
            foreach (var gid in Strings(u?["includeGroups"]).Concat(Strings(u?["excludeGroups"]))) await ReadGroup(gid);
        }
        foreach (var id in targets) await ReadUser(id);
        // Resolve user members of excluded groups only, not an unrelated tenant-wide inventory.
        foreach (var policy in policies)
        foreach (var gid in Strings(policy?["conditions"]?["users"]?["excludeGroups"]))
        foreach (var member in Items(groups[gid]?["members"]))
            if (member?["@odata.type"]?.GetValue<string>() == "#microsoft.graph.user") await ReadUser(member["id"]!.GetValue<string>());

        var definitions = await Get("roleManagement/directory/roleDefinitions?$select=id,templateId,displayName");
        var roleExclusions = new JsonObject();
        foreach (var role in policies.SelectMany(p => Strings(p?["conditions"]?["users"]?["excludeRoles"])).Distinct())
        {
            var definition = Items(definitions).SingleOrDefault(d => d?["templateId"]?.GetValue<string>() == role);
            if (definition is null) throw new InvalidOperationException("excluded_role_unresolved");
            var definitionId = Id(definition["id"]!.GetValue<string>());
            var roleAssignments = await Get("roleManagement/directory/roleAssignments?$filter=" + Uri.EscapeDataString("roleDefinitionId eq '" + definitionId + "'"));
            if (roleAssignments?["readStatus"] is not null) throw new InvalidOperationException("excluded_role_unreadable");
            roleExclusions[role] = roleAssignments;
            foreach (var assignment in Items(roleAssignments))
            {
                var principal = Id(assignment!["principalId"]!.GetValue<string>());
                await ReadUser(principal);
                if (users[principal]?["readStatus"]?.GetValue<int>() == 404)
                {
                    await ReadGroup(principal);
                    if (groups[principal]?["members"]?["readStatus"] is not null) throw new InvalidOperationException("role_group_unreadable");
                    foreach (var member in Items(groups[principal]?["members"]))
                        if (member?["@odata.type"]?.GetValue<string>() == "#microsoft.graph.user") await ReadUser(member["id"]!.GetValue<string>());
                }
            }
        }
        foreach (var policy in policies)
        foreach (var user in Strings(policy?["conditions"]?["users"]?["includeUsers"]))
            if (Guid.TryParse(user, out _)) await ReadUser(user);
        foreach (var id in users.Keys.ToArray())
        {
            memberships[id] = await Get($"users/{id}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName,isAssignableToRole");
            assignments[id] = await Get("roleManagement/directory/roleAssignments?$filter=" + Uri.EscapeDataString("principalId eq '" + id + "'"));
            managers[id] = await Get($"users/{id}/manager?$select=id,displayName,userPrincipalName");
            if (targets.Contains(id))
            {
                var result = await Get($"users/{id}/authentication/methods");
                methods[id] = result?["readStatus"] is not null ? result : new JsonArray(Items(result).Select(m => (JsonNode?)JsonValue.Create(m?["@odata.type"]?.GetValue<string>())).ToArray());
            }
        }
        var groupEligibility = new JsonObject();
        foreach (var g in memberships.Values.SelectMany(x => Items(x)).GroupBy(x => x!["id"]!.GetValue<string>()).Select(x => x.First()))
        {
            var id = Id(g!["id"]!.GetValue<string>());
            var metadata = await Get($"groups/{id}?$select=id,displayName,isAssignableToRole");
            groupEligibility[id] = metadata;
            if (metadata?["isAssignableToRole"]?.GetValue<bool>() == true && !assignments.ContainsKey(id))
                assignments[id] = await Get("roleManagement/directory/roleAssignments?$filter=" + Uri.EscapeDataString("principalId eq '" + id + "'"));
        }
        var policyInventory = await Get("identity/conditionalAccess/policies?$select=id,displayName,state,conditions,grantControls");
        var critical = "88dd1470-c1b9-481a-9f60-1fd3f0d46ddf";
        var certificateHints = await Get($"users/{critical}?$select=id,authorizationInfo");
        var certificateConfiguration = await Get("policies/authenticationMethodsPolicy/authenticationMethodConfigurations/X509Certificate");
        var hardware = await Get($"users/{critical}/authentication/hardwareOathMethods", beta: true);
        var hardwareSummary = hardware?["readStatus"] is not null ? hardware : new JsonObject { ["assignedMethodCount"] = Items(hardware).Count };
        var perUserStates = new JsonObject();
        foreach (var id in users.Keys)
            if (users[id]?["accountEnabled"]?.GetValue<bool>() == true)
                perUserStates[id] = await Get($"users/{id}/authentication/requirements", beta: true);
        var resultReport = new JsonObject { ["capturedAt"] = DateTimeOffset.UtcNow.ToString("O"), ["tenantId"] = Tenant,
            ["source"] = "live focused Graph GETs, separate from first collection", ["targetUserIds"] = new JsonArray(targets.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()),
            ["policies"] = policies, ["users"] = JsonSerializer.SerializeToNode(users), ["groups"] = JsonSerializer.SerializeToNode(groups),
            ["memberships"] = JsonSerializer.SerializeToNode(memberships), ["roleAssignments"] = JsonSerializer.SerializeToNode(assignments),
            ["roleDefinitions"] = definitions, ["excludedRoleAssignments"] = roleExclusions, ["groupRoleEligibility"] = groupEligibility,
            ["conditionalAccessPolicyInventory"] = policyInventory, ["managers"] = JsonSerializer.SerializeToNode(managers), ["authenticationMethodTypes"] = JsonSerializer.SerializeToNode(methods),
            ["criticalAccountCertificateHints"] = certificateHints, ["certificateAuthenticationConfiguration"] = certificateConfiguration,
            ["criticalAccountHardwareOath"] = hardwareSummary, ["perUserMfaStates"] = perUserStates, ["requests"] = requests, ["requestCount"] = calls,
            ["graphMutationRequests"] = 0, ["tokenPersisted"] = false };
        Console.WriteLine(resultReport.ToJsonString());
        http.Dispose();
    }
}
