using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed class AssuranceOptions
{
    public bool Enabled { get; set; }
    public Dictionary<Guid, AssuranceCustomerOptions> Customers { get; set; } = [];

    public static AssuranceOptions Read(IConfiguration section) => new()
    {
        Enabled = section.GetValue<bool>(nameof(Enabled)),
        Customers = ReadGuidMap(section.GetSection(nameof(Customers)), customer =>
        {
            var options = customer.Get<AssuranceCustomerOptions>() ?? new();
            options.ExcludedDeviceIds = ReadGuidMap(
                customer.GetSection(nameof(AssuranceCustomerOptions.ExcludedDeviceIds)),
                entry => entry.Get<AssuranceCoverageExclusion>()
                    ?? throw new InvalidOperationException("Assurance device exclusions require a reason and expiry"));
            return options;
        }),
    };

    // The configuration binder skips dictionaries keyed by Guid. Parse the IDs at the configuration boundary.
    private static Dictionary<Guid, T> ReadGuidMap<T>(IConfigurationSection section, Func<IConfigurationSection, T> read)
    {
        var values = new Dictionary<Guid, T>();
        foreach (var entry in section.GetChildren())
        {
            if (!Guid.TryParseExact(entry.Key, "D", out var id) || id == Guid.Empty || !values.TryAdd(id, read(entry)))
            {
                throw new InvalidOperationException($"Assurance {section.Key} requires unique, nonempty UUID keys");
            }
        }
        return values;
    }
}
public sealed class AssuranceCustomerOptions
{
    public string? SnapshotFile { get; set; }
    public string? BackupSnapshotFile { get; set; }
    public string? MailSnapshotFile { get; set; }
    public string? AteraInventoryFile { get; set; }
    public string? AteraCustomerId { get; set; }
    public int AgentMaxAgeHours { get; set; } = 72;
    public List<AssuranceDeviceBinding> Bindings { get; set; } = [];
    public Dictionary<string, AssuranceCoverageExclusion> ExcludedAteraAgentIds { get; set; } = [];
    public Dictionary<Guid, AssuranceCoverageExclusion> ExcludedDeviceIds { get; set; } = [];
}
public sealed record AssuranceDeviceBinding(string AteraAgentId, Guid DeviceId, Guid? EntraDeviceId = null);
public sealed record AssuranceCoverageExclusion(string Reason, DateTimeOffset ExpiresAt);

public static class OrganizationAssuranceInputs
{
    public static async Task<JsonElement> ReadAsync(string path, CancellationToken ct)
    {
        PrivateMaterial.CheckFile(path);
        await using var stream = File.OpenRead(path);
        using var output = new MemoryStream();
        var buffer = new byte[65536]; int length;
        while ((length = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (output.Length + length > 8 * 1024 * 1024) throw new FormatException("Assurance input exceeds limit");
            output.Write(buffer, 0, length);
        }
        using var document = JsonDocument.Parse(output.ToArray());
        return document.RootElement.Clone();
    }

    /// <param name="declaredWorkloads">SYS-005 declaredWorkloads of the current policy: retention for uploaded workloads.</param>
    public static async Task<Dictionary<string, JsonObject?>> LoadAsync(DbScope scope, AssuranceCustomerOptions options,
        ContractSchemas schemas, DateTimeOffset now, CancellationToken ct, JsonElement? declaredWorkloads = null)
    {
        var result = OrganizationAssurance.CheckIds.ToDictionary(id => id, _ => (JsonObject?)null);
        foreach (var (path, part) in new[] { (options.BackupSnapshotFile ?? options.SnapshotFile, "backup"),
                     (options.MailSnapshotFile ?? options.SnapshotFile, "mail") }.Where(item => item.Item1 is not null))
        {
            var snapshot = await ReadAsync(path!, ct);
            if (schemas.ValidateComponent("AssuranceSnapshot", snapshot).Count != 0
                || snapshot.GetProperty("organizationId").GetGuid() != scope.OrganizationId
                || snapshot.GetProperty("collectedAt").GetDateTimeOffset() > now) throw new FormatException("Invalid assurance snapshot binding");
            if (part == "backup" && snapshot.GetProperty("backup").ValueKind == JsonValueKind.Object)
                foreach (var id in new[] { "SYS-005", "SYS-006" }) result[id] = JsonNode.Parse(snapshot.GetProperty("backup").GetRawText())!.AsObject();
            if (part == "mail" && snapshot.GetProperty("mail").ValueKind == JsonValueKind.Object)
            {
                var connection = await TenantConnections.FindAsync(scope, scope.OrganizationId!.Value, ct);
                if (connection is { Status: "active", EntraTenantId: { } tenant }
                    && snapshot.GetProperty("mail").GetProperty("tenantId").GetGuid() == tenant)
                    foreach (var id in new[] { "SYS-007", "SYS-008", "SYS-009" }) result[id] = JsonNode.Parse(snapshot.GetProperty("mail").GetRawText())!.AsObject();
            }
        }
        // Without a configured backup file, the last uploaded documents of the active keys are the source (05).
        if ((options.BackupSnapshotFile ?? options.SnapshotFile) is null
            && await BackupUploads.EvidenceAsync(scope, declaredWorkloads, ct) is { } uploaded)
        {
            foreach (var id in new[] { "SYS-005", "SYS-006" }) result[id] = JsonNode.Parse(uploaded.ToJsonString())!.AsObject();
        }
        // Active Directory documents of the active upload keys: kinds, states and dates without names (05 «Данные каталога AD»).
        if (await DirectoryUploads.EvidenceAsync(scope, ct) is { } directory)
        {
            foreach (var id in new[] { "SYS-011", "SYS-012" }) result[id] = JsonNode.Parse(directory.ToJsonString())!.AsObject();
        }
        if (options.AteraInventoryFile is { } inventory)
            result["SYS-004"] = await CoverageAsync(scope, await ReadAsync(inventory, ct), options, now, ct);
        return result;
    }

    private static async Task<JsonObject> CoverageAsync(DbScope scope, JsonElement inventory, AssuranceCustomerOptions options,
        DateTimeOffset now, CancellationToken ct)
    {
        if (options.AteraCustomerId is not { } customer || !System.Text.RegularExpressions.Regex.IsMatch(customer, @"^[1-9][0-9]{0,19}$")
            || options.AgentMaxAgeHours is < 1 or > 720
            || inventory.GetProperty("schemaVersion").GetString() != "atera-readonly-inventory-v1"
            || inventory.GetProperty("customers").EnumerateArray().Count(c => c.GetProperty("customerId").GetString() == customer) != 1)
            throw new FormatException("Atera customer must be explicitly mapped");
        var allRows = inventory.GetProperty("agents").EnumerateArray().Where(a => a.GetProperty("customerId").GetString() == customer).ToArray();
        var excluded = new JsonArray();
        bool Excluded(string source, string id, AssuranceCoverageExclusion? value)
        {
            if (value is null) return false;
            if (string.IsNullOrWhiteSpace(value.Reason) || value.Reason.Length > 500 || value.Reason.Any(c => c < 32 || c is '<' or '>')
                || value.ExpiresAt > now.AddDays(365)) throw new FormatException("Coverage exclusions require a reason and a review within one year");
            if (value.ExpiresAt <= now) return false;
            if (excluded.Count >= 2000) throw new FormatException("Coverage exclusion limit exceeded");
            excluded.Add(new JsonObject { ["source"] = source, ["id"] = id, ["reason"] = value.Reason,
                ["expiresAt"] = UtcTimeConverter.Format(value.ExpiresAt) });
            return true;
        }
        var rows = allRows.Where(r => !Excluded("atera", r.GetProperty("agentId").GetString()!,
            options.ExcludedAteraAgentIds.GetValueOrDefault(r.GetProperty("agentId").GetString()!))).ToArray();
        if (rows.Length > 2000) throw new FormatException("Atera inventory exceeds limit");
        var agentIds = rows.Select(r => r.GetProperty("agentId").GetString()!).ToArray();
        var allIds = inventory.GetProperty("agents").EnumerateArray().Select(a => a.GetProperty("agentId").GetString()).ToArray();
        var unique = allIds.Length <= 2000 && allIds.Distinct(StringComparer.Ordinal).Count() == allIds.Length;
        if (agentIds.Any(id => !System.Text.RegularExpressions.Regex.IsMatch(id, @"^[1-9][0-9]{0,19}$"))) throw new FormatException("Invalid Atera identity");
        var captured = inventory.GetProperty("capturedAt").GetDateTimeOffset();
        var devices = (await Devices.ActiveAsync(scope, scope.OrganizationId!.Value, ct))
            .Where(d => !Excluded("agent", d.Id.ToString(), options.ExcludedDeviceIds.GetValueOrDefault(d.Id))).ToList();
        var bindingConflicts = options.Bindings.GroupBy(b => b.AteraAgentId).Count(g => g.Count() > 1)
            + options.Bindings.GroupBy(b => b.DeviceId).Count(g => g.Key == Guid.Empty || g.Count() > 1)
            + options.Bindings.Where(b => b.EntraDeviceId.HasValue).GroupBy(b => b.EntraDeviceId).Count(g => g.Key == Guid.Empty || g.Count() > 1);
        var intune = await CloudAsync(scope, "M365-008", ct);
        var defender = await CloudAsync(scope, "M365-009", ct);
        var facts = new JsonArray();
        foreach (var row in rows)
        {
            var id = row.GetProperty("agentId").GetString()!;
            var bindings = options.Bindings.Where(b => b.AteraAgentId == id).ToArray();
            var binding = bindings.Length == 1 ? bindings[0] : null;
            var device = devices.SingleOrDefault(d => d.Id == binding?.DeviceId);
            var agentState = bindings.Length > 1 ? "conflict" : binding is null ? "unmapped" : device is null ? "missing"
                : device.LastFullScanAt is not { } at ? "missing" : at > now ? null
                : now - at > TimeSpan.FromHours(options.AgentMaxAgeHours) ? "stale" : "present";
            string? CloudState(Observation? observation)
            {
                if (binding?.EntraDeviceId is not { } entra) return "unmapped";
                if (observation?.CollectionStatus != "collected") return null;
                using var evidence = JsonDocument.Parse(observation.Evidence!);
                var matches = evidence.RootElement.GetProperty("devices").EnumerateArray()
                    .Where(d => d.GetProperty("entraDeviceId").GetString()?.Equals(entra.ToString(), StringComparison.OrdinalIgnoreCase) == true).ToArray();
                if (matches.Length > 1) return "conflict";
                if (matches.Length == 0) return "missing";
                var seen = matches[0].GetProperty("lastSeenAt");
                return seen.ValueKind != JsonValueKind.String || seen.GetDateTimeOffset() > now ? null
                    : now - seen.GetDateTimeOffset() > TimeSpan.FromHours(options.AgentMaxAgeHours) ? "stale" : "present";
            }
            facts.Add(new JsonObject { ["ateraAgentId"] = id, ["deviceId"] = binding?.DeviceId.ToString(),
                ["entraDeviceId"] = binding?.EntraDeviceId?.ToString(), ["agent"] = agentState,
                ["intune"] = CloudState(intune), ["defender"] = CloudState(defender) });
        }
        JsonObject Source(Observation? observation)
        {
            var complete = observation?.CollectionStatus == "collected" && JsonNode.Parse(observation.Evidence!)!["complete"]!.GetValue<bool>();
            return new JsonObject { ["observedAt"] = observation is null ? null : UtcTimeConverter.Format(observation.ObservedAt), ["complete"] = complete };
        }
        return new JsonObject { ["atera"] = new JsonObject { ["observedAt"] = UtcTimeConverter.Format(captured),
            ["complete"] = inventory.GetProperty("complete").GetBoolean() && unique },
            ["agent"] = new JsonObject { ["observedAt"] = UtcTimeConverter.Format(now), ["complete"] = true },
            ["intune"] = Source(intune), ["defender"] = Source(defender),
            ["ambiguousBindings"] = bindingConflicts,
            ["excludedDevices"] = excluded,
            ["unmatchedAgentCount"] = devices.Count(d => !options.Bindings.Any(b => b.DeviceId == d.Id && agentIds.Contains(b.AteraAgentId, StringComparer.Ordinal))),
            ["devices"] = facts };
    }

    private static async Task<Observation?> CloudAsync(DbScope scope, string checkId, CancellationToken ct)
    {
        var connection = await TenantConnections.FindAsync(scope, scope.OrganizationId!.Value, ct);
        if (connection is not { Status: "active", EntraTenantId: { } tenant }) return null;
        return await (from o in scope.Db.Observations.AsNoTracking() join s in scope.Db.Subjects on new { o.OrganizationId, Id = o.SubjectId }
            equals new { s.OrganizationId, s.Id } where o.OrganizationId == scope.OrganizationId && o.CheckId == checkId
                && o.Source == "graph" && s.Type == "tenant" && s.Key == tenant.ToString()
            orderby o.ObservedAt descending, o.Id descending select o).FirstOrDefaultAsync(ct);
    }
}
