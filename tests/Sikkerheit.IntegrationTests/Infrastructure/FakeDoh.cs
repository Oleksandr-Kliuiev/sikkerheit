using System.Net;
using System.Text.Json.Nodes;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Public DNS over HTTPS for the tests (SYS-009): records by (name, type); any other name does not exist.</summary>
public sealed class FakeDoh : HttpMessageHandler
{
    public Dictionary<(string Name, string Type), string[]> Records { get; } = [];
    public List<Uri> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        lock (Requests) Requests.Add(request.RequestUri!);
        var query = System.Web.HttpUtility.ParseQueryString(request.RequestUri!.Query);
        var name = query["name"] ?? ""; var type = query["type"] ?? "";
        var code = type switch { "TXT" => 16, "CNAME" => 5, _ => 15 };
        var found = Records.TryGetValue((name, type), out var values);
        var answers = new JsonArray((values ?? []).Select(data => (JsonNode)new JsonObject
        {
            ["name"] = name + ".", ["type"] = code, ["data"] = type == "TXT" ? "\"" + data + "\"" : data + ".",
        }).ToArray());
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(new JsonObject { ["Status"] = found ? 0 : 3, ["Answer"] = answers }.ToJsonString()),
        });
    }
}
