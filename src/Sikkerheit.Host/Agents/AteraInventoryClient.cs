using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Agents;

/// <summary>Only supported GETs for an explicitly reviewed binding. Never executes or schedules remediation.</summary>
public sealed class AteraInventoryClient(HttpClient http, AteraInventoryOptions options, TimeProvider clock)
{
    public const string Host = "api.atera.com";
    public const int MaximumItems = 2000;

    public async Task<AteraInventoryDevice> ReadAsync(AteraDeviceBinding binding, CancellationToken ct)
    {
        using var agent = await GetAsync($"/api/v3/agents/{binding.AgentId}", ct);
        var row = agent.RootElement;
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("AgentID", out var id)
            || id.ValueKind != JsonValueKind.Number || !id.TryGetInt64(out var actual) || actual != binding.AgentId
            || !row.TryGetProperty("CustomerID", out var customer) || customer.ValueKind != JsonValueKind.Number || !customer.TryGetInt64(out var customerId)
            || customerId != binding.CustomerId || !Guid.TryParse(Text(row, "DeviceGuid"), out var guid)
            || guid != binding.DeviceGuid)
            throw new AteraInventoryException("identity_mismatch");
        var os = Text(row, "OS");
        var platform = os?.Contains("Windows", StringComparison.OrdinalIgnoreCase) == true ? "windows"
            : os?.Contains("mac", StringComparison.OrdinalIgnoreCase) == true ? "macos"
            : os?.Contains("linux", StringComparison.OrdinalIgnoreCase) == true ? "linux" : null;
        if (platform != binding.Platform) throw new AteraInventoryException("platform_mismatch");
        bool? online = row.TryGetProperty("Online", out var onlineValue) && onlineValue.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? onlineValue.GetBoolean() : null;
        var lastSeen = Timestamp(row, "LastSeen");
        var imported = clock.GetUtcNow();
        var device = new AteraInventoryDevice(binding.DeviceId, binding.AgentId, binding.CustomerId, binding.DeviceGuid,
            "imported", null, imported, Text(row, "AgentName"), os, online, lastSeen, null);
        try
        {
            using var available = await GetAsync($"/api/v3/agents/{binding.DeviceGuid}/available-patches", ct);
            var (availableAt, availableRows) = PatchRows(available.RootElement, binding.DeviceGuid, "availableUpdates");
            using var installed = await GetAsync($"/api/v3/agents/{binding.DeviceGuid}/installed-patches", ct);
            var (installedAt, installedRows) = PatchRows(installed.RootElement, binding.DeviceGuid, "installedUpdates");
            var patches = availableRows?.EnumerateArray().Select(p => new AteraPatch(Text(p, "name"), Text(p, "class"),
                Text(p, "kbId"), Text(p, "status"))).ToArray();
            // Only the two reviewed security-component families leave the installed history response.
            var history = binding.Platform == "macos" ? AteraSecurityHistory.Parse(installedRows, clock.GetUtcNow()) : (null, (string?)null);
            var installedHash = installedRows is { } items
                ? Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(items))) : null;
            return AteraInventoryStore.Quality(device with
                { Patches = new(availableAt, patches, installedAt, installedRows?.GetArrayLength(), installedHash, history.Item1, history.Item2) }, options, clock.GetUtcNow());
        }
        catch (AteraInventoryException error)
        {
            return device with { Status = "partial", ErrorCode = error.Code };
        }
    }

    /// <summary>
    /// The agents of one Atera customer (SYS-004, owner decision 2026-12-01): pages of 50 by a typed customer number, never the
    /// API's own next links. Every row must belong to that customer. Returns the agent number, computer name, last contact and OS.
    /// </summary>
    public async Task<(IReadOnlyList<(long AgentId, string MachineName, DateTimeOffset? LastSeen, string? OperatingSystem)> Agents, bool Complete)> ListCustomerAgentsAsync(
        long customerId, CancellationToken ct)
    {
        var agents = new List<(long, string, DateTimeOffset?, string?)>();
        for (var page = 1; page <= 40; page++)
        {
            using var body = await GetAsync($"/api/v3/agents/customer/{customerId}?page={page}&itemsInPage=50", ct);
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
                throw new AteraInventoryException("invalid_agent_list");
            foreach (var row in items.EnumerateArray())
            {
                if (!row.TryGetProperty("AgentID", out var id) || !id.TryGetInt64(out var agentId) || agentId <= 0
                    || !row.TryGetProperty("CustomerID", out var customer) || !customer.TryGetInt64(out var owner) || owner != customerId)
                    throw new AteraInventoryException("identity_mismatch");
                var name = Text(row, "MachineName") ?? Text(row, "AgentName");
                if (string.IsNullOrWhiteSpace(name)) continue;
                agents.Add((agentId, name.Trim(), Timestamp(row, "LastSeen"), Text(row, "OS")));
            }
            var pages = root.TryGetProperty("totalPages", out var total) && total.TryGetInt32(out var count) ? count : 1;
            if (page >= pages) return (agents, true);
            if (agents.Count > MaximumItems) break;
        }
        return (agents, false);
    }

    /// <summary>
    /// The agents of one Atera customer with the time each registered (install invitations, 2026-12-02). A reinstall
    /// registers a new agent, so the registration time tells which computers came after an invitation's download.
    /// </summary>
    public async Task<(IReadOnlyList<(long AgentId, string MachineName, DateTimeOffset RegisteredAt)> Agents, bool Complete)> ListCustomerRegistrationsAsync(
        long customerId, CancellationToken ct)
    {
        var agents = new List<(long, string, DateTimeOffset)>();
        for (var page = 1; page <= 40; page++)
        {
            using var body = await GetAsync($"/api/v3/agents/customer/{customerId}?page={page}&itemsInPage=50", ct);
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
                throw new AteraInventoryException("invalid_agent_list");
            foreach (var row in items.EnumerateArray())
            {
                if (!row.TryGetProperty("AgentID", out var id) || !id.TryGetInt64(out var agentId) || agentId <= 0
                    || !row.TryGetProperty("CustomerID", out var customer) || !customer.TryGetInt64(out var owner) || owner != customerId)
                    throw new AteraInventoryException("identity_mismatch");
                var name = Text(row, "MachineName") ?? Text(row, "AgentName");
                if (string.IsNullOrWhiteSpace(name) || Timestamp(row, "Created") is not { } created) continue;
                agents.Add((agentId, name.Trim(), created));
            }
            var pages = root.TryGetProperty("totalPages", out var total) && total.TryGetInt32(out var count) ? count : 1;
            if (page >= pages) return (agents, true);
            if (agents.Count > MaximumItems) break;
        }
        return (agents, false);
    }

    private (DateTimeOffset?, JsonElement?) PatchRows(JsonElement body, Guid expected, string field)
    {
        if (body.ValueKind != JsonValueKind.Object || !Guid.TryParse(Text(body, "deviceGuid"), out var actual) || actual != expected)
            throw new AteraInventoryException("patch_identity_mismatch");
        var at = Timestamp(body, "timestamp");
        if (!body.TryGetProperty(field, out var rows) || rows.ValueKind == JsonValueKind.Null) return (at, null);
        if (rows.ValueKind != JsonValueKind.Array || rows.GetArrayLength() > MaximumItems
            || rows.EnumerateArray().Any(p => p.ValueKind != JsonValueKind.Object))
            throw new AteraInventoryException("invalid_patch_array");
        return (at, rows);
    }

    private DateTimeOffset? Timestamp(JsonElement body, string name)
    {
        var value = Text(body, name);
        if (value is null) return null;
        if (!Regex.IsMatch(value, @"(?:Z|[+-]\d{2}:\d{2})$")
            || !DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
            throw new AteraInventoryException("invalid_source_timestamp");
        if (parsed > clock.GetUtcNow().AddMinutes(5)) throw new AteraInventoryException("source_timestamp_in_future");
        return parsed.ToUniversalTime();
    }

    private static string? Text(JsonElement body, string field)
    {
        if (!body.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String || value.GetString()!.Length > 512)
            throw new AteraInventoryException("invalid_source_field");
        if (value.GetString()!.Any(c => char.IsControl(c) || c is '\u200b' or '\u200e' or '\u200f'
            or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069' or '\ufeff'))
            throw new AteraInventoryException("invalid_source_field");
        return value.GetString();
    }

    private async Task<JsonDocument> GetAsync(string path, CancellationToken ct)
    {
        // Paths are constructed only from typed long/Guid identities, never API next links or arbitrary input URLs.
        var key = options.ApiKeyFile is { } file ? PrivateMaterial.ReadText(file) : "";
        if (key.Length is < 16 or > 8192 || key.Any(c => c < 33 || c > 126))
            throw new AteraInventoryException("credential_unavailable");
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://" + Host + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode) throw new AteraInventoryException("atera_http_" + (int)response.StatusCode);
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var buffer = new MemoryStream();
        var block = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(block, ct)) > 0)
        {
            if (buffer.Length + read > 2 * 1024 * 1024) throw new AteraInventoryException("response_too_large");
            buffer.Write(block, 0, read);
        }
        var bytes = buffer.ToArray();
        if (System.Text.Encoding.UTF8.GetString(bytes).Contains(key, StringComparison.Ordinal))
            throw new AteraInventoryException("credential_reflected");
        return JsonDocument.Parse(bytes);
    }
}
