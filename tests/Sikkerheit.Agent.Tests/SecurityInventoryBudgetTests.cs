using System.Text;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;

namespace Sikkerheit.Agent.Tests;

public sealed class SecurityInventoryBudgetTests
{
    [Fact]
    public void Unicode_inventory_is_bounded_and_cannot_drop_the_entire_scan()
    {
        var products = Enumerable.Range(0, 500).Select(i => new JsonObject
        {
            ["name"] = new string('\u65e5', 150) + i, ["publisher"] = new string('\u65e5', 160),
            ["version"] = "1.0", ["architecture"] = "unknown", ["scope"] = "machine",
        });
        var evidence = SoftwareInventoryEvidence.Create(products, true);
        Assert.False(evidence["complete"]!.GetValue<bool>());
        Assert.NotEmpty(evidence["products"]!.AsArray());
        Assert.True(Encoding.UTF8.GetByteCount(evidence.ToJsonString()) < 66 * 1024);
    }

    [Fact]
    public void Small_inventory_keeps_explicit_completeness()
    {
        var evidence = SoftwareInventoryEvidence.Create([], true);
        Assert.True(evidence["complete"]!.GetValue<bool>());
        Assert.Empty(evidence["products"]!.AsArray());
    }
}
