// Read existing portal app assignments only. No accounts, roles, grants or sessions are changed.
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

try
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
    const string tenant = "0d1a85ad-8071-4d43-bd29-602cebf92fe4";
    const string portal = "25113d33-4ca1-474f-978f-58d49440fcee";
    const string client = "ac9d372d-12db-45bc-af5b-c843e578c87d";
    var assertion = new FileClientAssertion(client,"/run/focused/graph.pfx","/run/focused/graph.password",TimeProvider.System);
    var token = await new AssertionGraphTokenProvider(client,assertion).GetTokenAsync(Guid.Parse(tenant),timeout.Token);
    using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };
    var calls = 0;
    var requests = new List<object>();
    async Task<JsonObject> Get(string path)
    {
        var uri = new Uri("https://graph.microsoft.com/v1.0/"+path);
        if (uri.Scheme!="https" || uri.Host!="graph.microsoft.com" || !uri.IsDefaultPort || uri.UserInfo.Length!=0 ||
            !(uri.AbsolutePath=="/v1.0/organization" || uri.AbsolutePath.StartsWith("/v1.0/servicePrincipals",StringComparison.Ordinal) ||
              uri.AbsolutePath.StartsWith("/v1.0/users/",StringComparison.Ordinal) || uri.AbsolutePath.StartsWith("/v1.0/groups/",StringComparison.Ordinal)))
            throw new InvalidOperationException("path_refused");
        if (++calls>40) throw new InvalidOperationException("request_budget");
        using var message = new HttpRequestMessage(HttpMethod.Get,uri);
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer",token);
        using var response = await http.SendAsync(message,timeout.Token);
        requests.Add(new { path=uri.AbsolutePath, status=(int)response.StatusCode });
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException("read_status_"+(int)response.StatusCode);
        var body = await response.Content.ReadAsByteArrayAsync(timeout.Token);
        if (body.Length>2_000_000) throw new InvalidOperationException("response_bound");
        var value = JsonNode.Parse(body)!.AsObject();
        if (value["@odata.nextLink"] is { } link)
        {
            var next = new Uri(link.GetValue<string>());
            if (next.Scheme!=uri.Scheme || next.Host!=uri.Host || !next.IsDefaultPort || next.UserInfo.Length!=0 || next.AbsolutePath!=uri.AbsolutePath)
                throw new InvalidOperationException("pagination_refused");
            var tail=await Get(next.PathAndQuery[6..]);
            foreach (var row in tail["value"]!.AsArray()) value["value"]!.AsArray().Add(row?.DeepClone());
            if (value["value"]!.AsArray().Count>2000) throw new InvalidOperationException("row_bound");
            value.Remove("@odata.nextLink");
        }
        return value;
    }
    var organization=await Get("organization?$select=id");
    if (organization["value"]!.AsArray().Single()!["id"]!.GetValue<string>()!=tenant) throw new InvalidOperationException("tenant_mismatch");
    var principals=await Get("servicePrincipals?$filter="+Uri.EscapeDataString("appId eq '"+portal+"'")+"&$select=id,appId,appRoles,appRoleAssignmentRequired");
    var principal=principals["value"]!.AsArray().Single()!;
    var id=Guid.Parse(principal["id"]!.GetValue<string>()).ToString();
    var roles=principal["appRoles"]!.AsArray().ToDictionary(r=>r!["id"]!.GetValue<string>(),r=>r!["value"]!.GetValue<string>());
    var assignments=await Get("servicePrincipals/"+id+"/appRoleAssignedTo?$select=id,principalId,principalDisplayName,principalType,appRoleId,resourceId");
    var effective=new List<object>();
    foreach (var assignment in assignments["value"]!.AsArray())
    {
        if (assignment!["resourceId"]!.GetValue<string>()!=id) throw new InvalidOperationException("resource_mismatch");
        var role=roles.GetValueOrDefault(assignment["appRoleId"]!.GetValue<string>(),"Unknown");
        var subject=Guid.Parse(assignment["principalId"]!.GetValue<string>()).ToString();
        var type=assignment["principalType"]!.GetValue<string>();
        if (type=="User") effective.Add(new { role, assignmentType=type, user=await Get("users/"+subject+"?$select=id,userPrincipalName,accountEnabled") });
        else if (type=="Group")
        {
            var members=await Get("groups/"+subject+"/transitiveMembers/microsoft.graph.user?$select=id,userPrincipalName,accountEnabled");
            foreach (var member in members["value"]!.AsArray()) effective.Add(new { role, assignmentType=type, user=member?.DeepClone() });
        }
    }
    Console.WriteLine(JsonSerializer.Serialize(new { capturedAt=DateTimeOffset.UtcNow, tenantId=tenant, portalClientId=portal,
        appRoleAssignmentRequired=principal["appRoleAssignmentRequired"], roles, assignments, effective, requests,
        requestCount=calls, graphMutationRequests=0, accountsCreated=0, assignmentsChanged=0 }));
    return 0;
}
catch (GraphTokenException error) { Console.Error.WriteLine("role_inventory_token_"+error.FailureCode);return 1; }
catch (Exception error)
{
    Console.Error.WriteLine("role_inventory_stopped_"+(System.Text.RegularExpressions.Regex.IsMatch(error.Message,"^[a-z_0-9]+$")?error.Message:error.GetType().Name));
    return 1;
}
