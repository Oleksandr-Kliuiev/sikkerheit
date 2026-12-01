using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.M365;

public sealed record CloudExtensionOutcome(IReadOnlyDictionary<string, string> Modules, IReadOnlyList<JsonObject> Observations);

/// <summary>Optional licensed services. Feature flags and active policy are both required before any request.</summary>
public sealed class CloudExtensionCollector(GraphClient graph, DefenderEndpointClient defender, M365Options options,
    ContractSchemas schemas, TimeProvider clock, ApplicationGovernanceCollector? applications = null)
{
    public static readonly IReadOnlyDictionary<string, string> Checks = new Dictionary<string, string>
        { ["M365-008"] = "intune_devices", ["M365-009"] = "defender_endpoint", ["M365-010"] = "secure_score",
          ["M365-011"] = "application_governance", ["M365-012"] = "application_governance" };

    /// <summary>beforeModule reports the progress of the run before a module is read.</summary>
    public async Task<CloudExtensionOutcome> CollectAsync(Guid tenant, IReadOnlySet<string> active, Func<string, Task>? beforeModule,
        CancellationToken ct)
    {
        var modules = Checks.Values.Distinct().ToDictionary(m => m, _ => "skipped");
        var observations = new List<JsonObject>();
        JsonObject? appEvidence = null;
        string? appReason = null;
        var appsAttempted = false;
        foreach (var (id, module) in Checks)
        {
            if (!active.Contains(id)) continue;
            var enabled = id switch { "M365-008" => options.IntuneEnabled, "M365-009" => options.DefenderEndpointEnabled,
                "M365-010" => options.SecureScoreEnabled, _ => options.ApplicationGovernanceEnabled && applications is not null };
            if (id is "M365-011" or "M365-012" && appsAttempted)
            {
                observations.Add(Observation(tenant, id, appEvidence?.DeepClone().AsObject(), appReason));
                continue;
            }
            JsonObject? evidence = null;
            string? reason = "partial_data";
            if (enabled)
            {
                if (beforeModule is not null)
                {
                    await beforeModule(module);
                }
                try
                {
                    evidence = id switch
                    {
                        "M365-008" => Intune(await graph.GetAllPagesAsync(tenant,
                            "v1.0/deviceManagement/managedDevices?$select=id,azureADDeviceId,lastSyncDateTime,complianceState,isEncrypted&$top=500",
                            GraphLimit.Default, ct, maxPages: 5)),
                        "M365-009" => Endpoint(await defender.MachinesAsync(tenant, ct)),
                        "M365-010" => Score(await graph.GetAsync(tenant, "v1.0/security/secureScores?$top=1", GraphLimit.Default, ct)),
                        _ => appsAttempted ? appEvidence?.DeepClone().AsObject() : await applications!.CollectAsync(tenant, ct),
                    };
                    reason = evidence is null ? "partial_data" : null;
                    modules[module] = evidence is not null && (!evidence.ContainsKey("complete") || evidence["complete"]!.GetValue<bool>())
                        ? "available" : "partial";
                }
                catch (GraphException error)
                {
                    reason = error.Failure == GraphFailure.Forbidden ? "permission_denied" : error.Failure == GraphFailure.NotFound ? "partial_data" : "temporary_error";
                    modules[module] = error.Failure == GraphFailure.Forbidden ? "permission_missing"
                        : error.Failure == GraphFailure.NotFound ? "partial" : "temporary_error";
                }
                catch (GraphTokenException error)
                {
                    reason = error.FailureCode == "consent_missing" ? "permission_denied" : "temporary_error";
                    modules[module] = reason == "permission_denied" ? "permission_missing" : "temporary_error";
                }
                catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException
                    or HttpRequestException or OperationCanceledException)
                {
                    if (ct.IsCancellationRequested) ct.ThrowIfCancellationRequested();
                    modules[module] = "temporary_error";
                    reason = "temporary_error";
                }
            }
            var observation = Observation(tenant, id, evidence, reason);
            if (schemas.ValidateStandalone("graph-observation.schema.json", JsonSerializer.SerializeToElement(observation)).Count != 0)
            {
                observation = Observation(tenant, id, null, "partial_data");
                modules[module] = "partial";
            }
            observations.Add(observation);
            if (id is "M365-011" or "M365-012")
            {
                appEvidence = observation["evidence"]?.DeepClone().AsObject();
                appReason = observation["reasonCode"]?.GetValue<string>();
                appsAttempted = true;
            }
        }
        return new(modules, observations);
    }

    private JsonObject Observation(Guid tenant, string id, JsonObject? evidence, string? reason)
    {
        var result = new JsonObject { ["checkId"] = id, ["collectorVersion"] = "0.3.3",
            ["subject"] = new JsonObject { ["type"] = "tenant", ["key"] = tenant.ToString("D") },
            ["observedAt"] = clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            ["collectionStatus"] = evidence is null ? "unavailable" : "collected" };
        if (evidence is null) result["reasonCode"] = reason;
        else result["evidence"] = evidence;
        return result;
    }

    private static string? String(JsonElement e, string name) => e.TryGetProperty(name, out var value)
        && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    private static string? Id(JsonElement e, string name) => Guid.TryParse(String(e, name), out var id) && id != Guid.Empty ? id.ToString("D") : null;
    private static string? Date(JsonElement e, string name)
    {
        var text = String(e, name);
        if (text is null || !System.Text.RegularExpressions.Regex.IsMatch(text,
            @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$")) return null;
        return DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture) : null;
    }

    private static JsonObject Intune(GraphPages pages)
    {
        var complete = pages.Complete && pages.Items.Count <= 2000;
        var devices = new JsonArray();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in pages.Items.Take(2000))
        {
            var id = Id(item, "id");
            if (id is null || !seen.Add(id)) { complete = false; continue; }
            var state = String(item, "complianceState");
            if (state is not ("compliant" or "noncompliant" or "inGracePeriod" or "conflict" or "error" or "configManager" or "notApplicable")) state = "unknown";
            devices.Add(new JsonObject { ["id"] = id, ["entraDeviceId"] = Id(item, "azureADDeviceId"),
                ["lastSeenAt"] = Date(item, "lastSyncDateTime"), ["complianceState"] = state,
                ["encrypted"] = item.TryGetProperty("isEncrypted", out var enc) && enc.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? enc.GetBoolean() : null });
        }
        return new JsonObject { ["complete"] = complete, ["devices"] = devices };
    }

    private static JsonObject Endpoint(GraphPages pages)
    {
        var devices = new JsonArray();
        var complete = pages.Complete;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in pages.Items)
        {
            var id = String(item, "id");
            if (string.IsNullOrWhiteSpace(id) || id.Length > 80 || !seen.Add(id)) { complete = false; continue; }
            var risk = String(item, "riskScore")?.ToLowerInvariant();
            var health = String(item, "healthStatus")?.ToLowerInvariant();
            devices.Add(new JsonObject { ["id"] = id, ["entraDeviceId"] = Id(item, "aadDeviceId"),
                ["lastSeenAt"] = Date(item, "lastSeen"),
                ["health"] = health is "active" or "inactive" or "impaired" ? health : "unknown",
                ["risk"] = risk is "none" or "low" or "medium" or "high" ? risk : "unknown",
                ["onboarded"] = String(item, "onboardingStatus")?.ToLowerInvariant() switch
                    { "onboarded" => true, "canbeonboarded" or "offboarded" => false, _ => (bool?)null } });
        }
        return new JsonObject { ["complete"] = complete, ["devices"] = devices };
    }

    private static JsonObject? Score(JsonElement body)
    {
        if (!body.TryGetProperty("value", out var values) || values.ValueKind != JsonValueKind.Array || values.GetArrayLength() != 1) return null;
        var item = values[0];
        if (Date(item, "createdDateTime") is not { } date || !item.TryGetProperty("currentScore", out var current)
            || !current.TryGetDouble(out var c) || !item.TryGetProperty("maxScore", out var max)
            || !max.TryGetDouble(out var m) || !double.IsFinite(c) || !double.IsFinite(m) || c < 0 || m <= 0 || c > m) return null;
        return new JsonObject { ["createdAt"] = date, ["currentScore"] = c, ["maxScore"] = m };
    }
}
