using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.UnitTests;

/// <summary>
/// Applies the standard policy to saved client policies (SIKKERHEIT_STANDARD_POLICIES: a JSON array of {name, configuration, connected})
/// and validates the result, before a release brings real policies to the standard. Prints what changes per client.
/// </summary>
public sealed class StandardPolicyOnRequestTests(ITestOutputHelper output)
{
    [Fact]
    public void Saved_policies_become_valid_standard_policies_on_request()
    {
        if (Environment.GetEnvironmentVariable("SIKKERHEIT_STANDARD_POLICIES") is not { Length: > 0 } path) return;
        var schemas = new ContractSchemas();
        var standard = new StandardPolicy(new PolicyRules(schemas), new ConfigurationBuilder().Build());
        foreach (var client in JsonNode.Parse(File.ReadAllText(path))!.AsArray())
        {
            var before = JsonSerializer.SerializeToElement(client!["configuration"]);
            var after = standard.Apply(before, client["connected"]!.GetValue<bool>() ? Guid.NewGuid() : null);
            var errors = schemas.ValidateComponent("PolicyConfiguration", after);
            Assert.True(errors.Count == 0, client["name"] + ": " + string.Join("; ", errors.Take(10)));
            PolicyRules.Validate(after, tenantKnown: true);
            Assert.Equal(after.GetRawText(), standard.Apply(after, null).GetRawText());
            var oldChecks = before.GetProperty("checks"); var newChecks = after.GetProperty("checks");
            var oldActive = before.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()).ToHashSet();
            var newActive = after.GetProperty("activeCheckIds").EnumerateArray().Select(e => e.GetString()).ToHashSet();
            string Mode(JsonElement checks, string id) => checks.TryGetProperty(id, out var c) ? c.GetProperty("assessmentMode").GetString()! : "-";
            var assessed = Catalog.Checks.Select(c => c.CheckId).Where(id => Mode(newChecks, id) == "assessed" && Mode(oldChecks, id) != "assessed").ToList();
            output.WriteLine($"{client["name"]}: now assessed {string.Join(", ", assessed)}; newly collected {string.Join(", ", newActive.Except(oldActive))}");
        }
    }
}
