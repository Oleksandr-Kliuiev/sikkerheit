using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>
/// A real new client starts with the core only (CorePolicyTests). The scenario tests exercise the whole catalog, so their
/// organization gets the policy they were written against: every check configured, the Microsoft 365, Windows and Mac ones active.
/// </summary>
public static class TestPolicy
{
    public const string Reason = "Test";

    public static string AllChecks { get; } = Build();

    private static string Build()
    {
        var rules = new PolicyRules(new ContractSchemas());
        var policy = JsonNode.Parse(rules.DefaultConfiguration)!.AsObject();
        var checks = policy["checks"]!.AsObject();
        foreach (var id in Catalog.OffByDefaultServerIds) checks[id] = rules.CheckDefaults(id);
        policy["activeCheckIds"] = new JsonArray(Catalog.Checks.Select(c => c.CheckId)
            .Where(id => id.StartsWith("WIN-", StringComparison.Ordinal) || id.StartsWith("MAC-", StringComparison.Ordinal)
                         || string.CompareOrdinal(id, "M365-001") >= 0 && string.CompareOrdinal(id, "M365-007") <= 0)
            .Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        return policy.ToJsonString();
    }

    /// <summary>A reason on every active check outside the core: what the portal or a template asks for.</summary>
    public static JsonObject WithReasons(JsonObject policy)
    {
        var active = policy["activeCheckIds"]!.AsArray().Select(x => x!.GetValue<string>()).ToHashSet();
        foreach (var (id, node) in policy["checks"]!.AsObject())
        {
            if (node is JsonObject check && PolicyRules.NeedsReason(id) && !check.ContainsKey("enabledReason")
                && (id.StartsWith("SYS-", StringComparison.Ordinal) || active.Contains(id)))
                check["enabledReason"] = Reason;
        }
        return policy;
    }

    /// <summary>Puts <see cref="AllChecks"/> into policy version 1 of the organization, so the version numbers of a test stay.</summary>
    public static async Task WidenFirstPolicyAsync(DbScopes scopes, Guid organization, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organization, ct);
        var revision = await scope.Db.PolicyRevisions.SingleAsync(p => p.OrganizationId == organization && p.Version == 1, ct);
        revision.Configuration = AllChecks;
        await scope.Db.SaveChangesAsync(ct);
        await scope.CommitAsync(ct);
    }
}
