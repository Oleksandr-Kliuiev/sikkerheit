using System.Text.Json;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

/// <summary>Owner decision of 2026-11-08: a core of 18 controls; a new client starts with it and nothing else.</summary>
public sealed class CorePolicyTests
{
    private static readonly ContractSchemas Schemas = new();

    private static JsonElement NewClient() => JsonDocument.Parse(new PolicyRules(Schemas).DefaultConfiguration).RootElement;

    [Fact]
    public void The_core_is_18_controls_in_four_areas_over_21_checks()
    {
        Assert.Equal(["accounts", "pcs", "data", "visibility"], Catalog.CoreAreas);
        Assert.Equal(18, Catalog.CoreControls.Count);
        Assert.Equal(21, Catalog.CoreCheckIds.Count);
        Assert.Equal(21, Catalog.CoreCheckIds.Distinct().Count());
        Assert.Equal([6, 8, 2, 2], Catalog.CoreAreas.Select(area => Catalog.CoreControls.Count(c => c.Area == area)));
        Assert.All(Catalog.CoreCheckIds.Concat(Catalog.DataPrerequisiteIds), id => Assert.Contains(Catalog.Checks, c => c.CheckId == id));
    }

    [Fact]
    public void A_new_client_starts_with_the_core_and_only_the_data_it_needs()
    {
        var policy = NewClient();
        Assert.Empty(Schemas.ValidateComponent("PolicyConfiguration", policy));
        PolicyRules.Validate(policy);

        var active = policy.GetProperty("activeCheckIds").EnumerateArray().Select(x => x.GetString()!).Order(StringComparer.Ordinal).ToArray();
        var expected = Catalog.CoreCheckIds.Where(id => !id.StartsWith("SYS-", StringComparison.Ordinal)).Concat(["WIN-011", "WIN-015", "MAC-008"])
            .Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(expected, active);

        // A server check is on while it has an entry: the core's are there, the others are not.
        var checks = policy.GetProperty("checks");
        Assert.All(Catalog.CoreCheckIds, id => Assert.True(checks.TryGetProperty(id, out _), id));
        Assert.All(new[] { "SYS-007", "SYS-008", "SYS-009", "SYS-010", "SYS-011", "SYS-012" }, id => Assert.False(checks.TryGetProperty(id, out _), id));
        Assert.Equal(new[] { "SYS-007", "SYS-008", "SYS-009", "SYS-010", "SYS-011", "SYS-012" }, Catalog.OffByDefaultServerIds.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_template_cannot_carry_the_reason_of_a_client()
    {
        var oneOf = Schemas.Api.GetProperty("components").GetProperty("schemas").GetProperty("PolicyTemplateContent").GetProperty("oneOf");
        foreach (var scope in oneOf.EnumerateArray())
            foreach (var check in scope.GetProperty("properties").GetProperty("checks").GetProperty("properties").EnumerateObject())
                Assert.False(check.Value.GetProperty("properties").TryGetProperty("enabledReason", out _), check.Name);
    }
}
