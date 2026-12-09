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
    /// <param name="atera">The Atera API: with the customer number in the policy (SYS-004 ateraCustomerId) the PCs are read from it.</param>
    public static async Task<Dictionary<string, JsonObject?>> LoadAsync(DbScope scope, AssuranceCustomerOptions options,
        ContractSchemas schemas, DateTimeOffset now, CancellationToken ct, JsonElement? declaredWorkloads = null,
        AteraInventoryClient? atera = null, string? ateraCustomerId = null)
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
        else if (atera is not null && ateraCustomerId is not null && long.TryParse(ateraCustomerId, out var customerNumber) && customerNumber > 0)
            result["SYS-004"] = await CoverageFromAteraAsync(scope, atera, customerNumber, options, now, ct);
        return result;
    }

    /// <summary>
    /// SYS-004 from the Atera API (owner decision 2026-12-01): the customer's Atera agents, each bound to the active PC with the
    /// same computer name. A name that two PCs or two agents share is left unbound (it shows as a gap, never as a guess).
    /// </summary>
    public const int AteraActiveDays = 30;

    private static async Task<JsonObject> CoverageFromAteraAsync(DbScope scope, AteraInventoryClient atera, long customerId,
        AssuranceCustomerOptions options, DateTimeOffset now, CancellationToken ct)
    {
        var (all, complete) = await atera.ListCustomerAgentsAsync(customerId, ct);
        // Workstations in use only (owner decisions 2026-12-01): servers are not expected to carry the agent, and an Atera
        // agent that has not reported for 30 days belongs to a PC out of use.
        var agents = all.Where(a => a.OperatingSystem?.Contains("Server", StringComparison.OrdinalIgnoreCase) != true
            && !(a.LastSeen is { } seen && now - seen > TimeSpan.FromDays(AteraActiveDays))).ToList();
        var customer = customerId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var devices = await Devices.ActiveAsync(scope, scope.OrganizationId!.Value, ct);
        // A computer name without its DNS domain: Atera reports some Macs and Linux PCs by their full name.
        static string Key(string name) => name.Trim().Split('.')[0].ToUpperInvariant();
        var deviceNames = devices.GroupBy(d => Key(d.DisplayName)).Where(g => g.Count() == 1).ToDictionary(g => g.Key, g => g.Single().Id);
        var agentNames = agents.GroupBy(a => Key(a.MachineName)).Where(g => g.Count() == 1).Select(g => g.Key).ToHashSet();
        var bindings = agents.Where(a => agentNames.Contains(Key(a.MachineName)) && deviceNames.ContainsKey(Key(a.MachineName)))
            .Select(a => new AssuranceDeviceBinding(a.AgentId.ToString(System.Globalization.CultureInfo.InvariantCulture), deviceNames[Key(a.MachineName)]))
            .ToList();
        var inventory = JsonSerializer.SerializeToElement(new JsonObject
        {
            ["schemaVersion"] = "atera-readonly-inventory-v1", ["capturedAt"] = UtcTimeConverter.Format(now), ["complete"] = complete,
            ["customers"] = new JsonArray(new JsonObject { ["customerId"] = customer }),
            ["agents"] = new JsonArray(agents.Select(a => (JsonNode)new JsonObject
            {
                ["agentId"] = a.AgentId.ToString(System.Globalization.CultureInfo.InvariantCulture), ["customerId"] = customer,
                // The technician finds a PC without the agent by its name, not by the Atera agent id.
                ["name"] = CoverageName(a.MachineName),
            }).ToArray()),
        });
        var bound = new AssuranceCustomerOptions
        {
            AteraCustomerId = customer, AgentMaxAgeHours = options.AgentMaxAgeHours, Bindings = bindings,
            ExcludedAteraAgentIds = options.ExcludedAteraAgentIds, ExcludedDeviceIds = options.ExcludedDeviceIds,
        };
        return await CoverageAsync(scope, inventory, bound, now, ct);
    }

    /// <summary>A computer name as the evidence contract accepts it: trimmed, at most 256 characters, no control characters or markup.</summary>
    internal static string? CoverageName(string? machineName)
    {
        var name = machineName?.Trim();
        return string.IsNullOrEmpty(name) || name.Length > 256 || name.Any(c => c < 32 || c is '<' or '>') ? null : name;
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
            var fact = new JsonObject { ["ateraAgentId"] = id, ["deviceId"] = binding?.DeviceId.ToString(),
                ["entraDeviceId"] = binding?.EntraDeviceId?.ToString(), ["agent"] = agentState,
                ["intune"] = CloudState(intune), ["defender"] = CloudState(defender) };
            // Only the Atera API path carries names; a file inventory has none and the field is left out.
            if (row.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String) fact["name"] = name.GetString();
            facts.Add(fact);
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

/// <summary>
/// atera_coverage (hourly, organizations whose policy names their Atera customer; owner decision 2026-12-01): SYS-004 from the
/// customer's Atera agents and the PCs with the same computer name. No binding list or inventory file on the server is needed.
/// </summary>
public sealed class AteraCoverageJob(DbScopes scopes, AteraInventoryClient atera, AssuranceOptions options, ContractSchemas schemas,
    TimeProvider clock, ILogger<AteraCoverageJob> logger, Organizations.StandardPolicy? standardPolicy = null) : Jobs.IJobHandler
{
    public string Type => "atera_coverage";

    /// <summary>SYS-004 ateraCustomerId of a policy, or null.</summary>
    public static string? CustomerOf(string configuration)
    {
        using var document = JsonDocument.Parse(configuration);
        return document.RootElement.GetProperty("checks").TryGetProperty("SYS-004", out var check)
            && check.TryGetProperty("parameters", out var parameters) && parameters.TryGetProperty("ateraCustomerId", out var id)
            && id.ValueKind == JsonValueKind.String ? id.GetString() : null;
    }

    public async Task ExecuteAsync(Jobs.JobLease lease, CancellationToken ct)
    {
        var org = lease.OrganizationId!.Value;
        await using var scope = await scopes.OrganizationAsync(org, ct);
        if (!await lease.HoldAsync(scope, ct)) throw new Jobs.JobLeaseLostException();
        var policy = await Organizations.Policies.CurrentAsync(scope, ct);
        if (await Organizations.OrganizationLifecycle.FindAsync(scope, forUpdate: true, ct) is { Status: "active" } && policy is not null
            && CustomerOf(policy.Configuration) is { } customer)
        {
            JsonObject? coverage = null;
            try
            {
                var facts = await OrganizationAssuranceInputs.LoadAsync(scope, options.Customers.GetValueOrDefault(org) is { } c
                    ? new AssuranceCustomerOptions { AgentMaxAgeHours = c.AgentMaxAgeHours, ExcludedAteraAgentIds = c.ExcludedAteraAgentIds,
                        ExcludedDeviceIds = c.ExcludedDeviceIds } : new AssuranceCustomerOptions(),
                    schemas, clock.GetUtcNow(), ct, atera: atera, ateraCustomerId: customer);
                coverage = facts["SYS-004"];
            }
            catch (Exception error) when (error is AteraInventoryException or HttpRequestException or JsonException or FormatException
                or InvalidOperationException or KeyNotFoundException or IOException)
            {
                logger.LogWarning("Atera coverage unavailable ({Type})", error is AteraInventoryException a ? a.Code : error.GetType().Name);
            }
            await OrganizationAssurance.WriteAsync(scope, policy, new Dictionary<string, JsonObject?> { ["SYS-004"] = coverage }, schemas,
                clock.GetUtcNow(), "source_change", ct, standardPolicy?.Enabled == true, only: ["SYS-004"]);
        }
        await lease.CompleteAsync(scope, ct);
        await scope.CommitAsync(ct);
    }
}
