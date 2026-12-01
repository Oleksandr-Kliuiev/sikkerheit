using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed class AteraTicketOptions
{
    public bool Enabled { get; set; }
    public bool LiveWritesApproved { get; set; }
    public bool ApiContractApproved { get; set; }
    public string? ApiKeyFile { get; set; }
    public Dictionary<Guid, AteraCustomerMapping> Customers { get; set; } = [];
    // Extra required fields come from the owner's current Atera API schema, never guessed API enums.
    public Dictionary<string, JsonElement> CreateFields { get; set; } = [];
}

public sealed class AteraCustomerMapping
{
    public long CustomerId { get; set; }
    public long? TechnicianId { get; set; }
    public string[] CheckIds { get; set; } = [];
}

public sealed record AteraDelivery(Guid Id, Guid OrganizationId, long CustomerId, long? TechnicianId, string Title);
public sealed class AteraDeliveryException(bool uncertain) : Exception("Atera delivery did not produce a verified receipt")
{
    public bool Uncertain { get; } = uncertain;
}

public sealed class AteraTicketClient(HttpClient http, AteraTicketOptions options)
{
    public const string Host = "app.atera.com";
    public static string Marker(Guid id) => "[Sikkerheit:" + id.ToString("D") + "]";

    public async Task<long> CreateAsync(AteraDelivery delivery, CancellationToken ct)
    {
        if (!options.Enabled || !options.LiveWritesApproved || !options.ApiContractApproved)
            throw new InvalidOperationException("Atera live writes require explicit activation and a reviewed API contract");
        var body = new JsonObject();
        foreach (var (name, value) in options.CreateFields)
        {
            if (new[] { "CustomerID", "TicketTitle", "TechnicianContactID", "FirstComment" }
                .Contains(name, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("Protected Atera ticket field override");
            body[name] = JsonNode.Parse(value.GetRawText());
        }
        body["CustomerID"] = delivery.CustomerId;
        body["TicketTitle"] = delivery.Title + " " + Marker(delivery.Id);
        body["FirstComment"] = "Security finding requires review. Reference " + Marker(delivery.Id);
        if (delivery.TechnicianId is { } technician) body["TechnicianContactID"] = technician;
        using var request = Request(HttpMethod.Post, "/api/v3/tickets");
        request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        try
        {
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
                throw new AteraDeliveryException((int)response.StatusCode >= 500 || response.StatusCode is HttpStatusCode.RequestTimeout
                    || (int)response.StatusCode is >= 300 and < 400);
            var result = await BodyAsync(response, ct);
            if (!result.TryGetProperty("TicketID", out var id) || !id.TryGetInt64(out var ticket) || ticket <= 0)
                throw new AteraDeliveryException(true);
            if (result.TryGetProperty("CustomerID", out var customer) && (!customer.TryGetInt64(out var actual) || actual != delivery.CustomerId))
                throw new AteraDeliveryException(true);
            return ticket;
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or JsonException)
        {
            throw new AteraDeliveryException(true);
        }
    }

    public async Task<long?> ReconcileAsync(AteraDelivery delivery, CancellationToken ct)
    {
        var matches = new HashSet<long>();
        for (var page = 1; page <= 100; page++)
        {
            using var request = Request(HttpMethod.Get, $"/api/v3/tickets?page={page}&itemsInPage=100");
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;
            var body = await BodyAsync(response, ct);
            if (!body.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array) return null;
            foreach (var item in items.EnumerateArray())
            {
                if (!item.TryGetProperty("CustomerID", out var customer) || !customer.TryGetInt64(out var actual)
                    || actual != delivery.CustomerId || !item.TryGetProperty("TicketTitle", out var title)
                    || title.ValueKind != JsonValueKind.String || !title.GetString()!.EndsWith(" " + Marker(delivery.Id), StringComparison.Ordinal)) continue;
                if (!item.TryGetProperty("TicketID", out var id) || !id.TryGetInt64(out var ticket) || ticket <= 0) return null;
                matches.Add(ticket);
            }
            if (items.GetArrayLength() < 100) return matches.Count == 1 ? matches.Single() : null;
        }
        return null;
    }

    private HttpRequestMessage Request(HttpMethod method, string path)
    {
        if (string.IsNullOrEmpty(options.ApiKeyFile) || new FileInfo(options.ApiKeyFile).Length > 8192)
            throw new InvalidOperationException("Atera credential file is required");
        var key = PrivateMaterial.ReadText(options.ApiKeyFile);
        if (key.Length < 16 || key.Any(c => c < 33 || c > 126)) throw new InvalidOperationException("Invalid Atera credential");
        var request = new HttpRequestMessage(method, "https://" + Host + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return request;
    }

    private static async Task<JsonElement> BodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > 2 * 1024 * 1024) throw new AteraDeliveryException(true);
        await using var input = await response.Content.ReadAsStreamAsync(ct);
        using var output = new MemoryStream();
        var bytes = new byte[32768];
        int read;
        while ((read = await input.ReadAsync(bytes, ct)) > 0)
        {
            if (output.Length + read > 2 * 1024 * 1024) throw new AteraDeliveryException(true);
            output.Write(bytes, 0, read);
        }
        using var document = JsonDocument.Parse(output.ToArray());
        return document.RootElement.Clone();
    }
}
