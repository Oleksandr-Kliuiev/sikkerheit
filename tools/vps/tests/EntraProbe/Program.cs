using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

// Credentials remain on the VPS. Tokens are used in memory and never printed or written to disk.
var config = new ConfigurationBuilder().AddJsonFile("/etc/sikkerheit/appsettings.vps.json").Build();
var tenant = Guid.Parse(config["M365:CompanyTenantId"]!);
var results = new List<object>();
try
{
    foreach (var name in new[] { "M365", "Auth:Entra" })
    {
        var clientId = config[name + ":ClientId"]!;
        var assertion = new FileClientAssertion(clientId, config[name + ":CertificateFile"]!,
            config[name + ":CertificatePasswordFile"]!, TimeProvider.System);
        var provider = new AssertionGraphTokenProvider(clientId, assertion);
        var token = await provider.GetTokenAsync(tenant, CancellationToken.None);
        // Graph tokens are opaque to clients and can be encrypted. Permission assignments are
        // checked independently by verify_entra.py; do not decode or persist access tokens.
        if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException("Token acquisition returned no token");
        if (name == "M365")
        {
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await http.GetAsync("https://graph.microsoft.com/v1.0/organization?$select=id");
            if (!response.IsSuccessStatusCode) throw new InvalidOperationException("Organization metadata probe returned " + (int)response.StatusCode);
            using var organization = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var items = organization.RootElement.GetProperty("value").EnumerateArray().ToArray();
            if (items.Length != 1 || items[0].GetProperty("id").GetString() != tenant.ToString())
                throw new InvalidOperationException("Organization did not match the company tenant");
        }
        results.Add(new { application = name, certificateAssertionAccepted = true,
            organizationMetadataRead = name == "M365" });
    }
    Console.WriteLine(JsonSerializer.Serialize(new { tenantId = tenant, results, interactivePortalMfaVerified = false }));
    return 0;
}
catch (GraphTokenException error)
{
    // MSAL inner exceptions can carry protocol details. Return only the closed failure code.
    Console.Error.WriteLine("Entra credential probe failed: " + error.FailureCode);
    return 1;
}
catch (Exception error)
{
    Console.Error.WriteLine("Entra credential probe failed: " + error.GetType().Name);
    return 1;
}
