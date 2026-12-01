using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class M365PreviewApplicabilityTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-27T12:00:00Z");
    private static Subject User() => new() { Id = Guid.NewGuid(), Type = "user", Key = Guid.NewGuid().ToString() };
    private static Observation Input(Subject user, string check, string? evidence, string status = "collected") =>
        new() { Id = Guid.NewGuid(), SubjectId = user.Id, CheckId = check, Source = "graph", ObservedAt = Now,
            CollectionStatus = status, Evidence = evidence, ReasonCode = status == "unavailable" ? "graph_forbidden" : null };

    [Theory]
    [InlineData("collected")]
    [InlineData("unavailable")]
    public void Only_reported_admins_are_subjects_but_unavailable_admin_data_stays_applicable(string status)
    {
        var ordinary = User(); var admin = User();
        var facts = new SavedFacts([ordinary, admin], [], new Dictionary<(Guid, string), Observation>
        {
            [(admin.Id, "M365-002")] = Input(admin, "M365-002", null, status),
        });
        var check = Catalog.Checks.Single(c => c.CheckId == "M365-002");
        Assert.False(facts.Applies(ordinary, check));
        Assert.True(facts.Applies(admin, check));
        Assert.True(facts.Applies(ordinary, Catalog.Checks.Single(c => c.CheckId == "M365-001")));
    }

    [Fact]
    public void Preview_does_not_invent_unknown_admins_or_stale_pairs_for_ordinary_users()
    {
        var ordinary = User(); var admin = User();
        const string user = """{"accountEnabled":true,"userType":"Member","directorySyncAccount":false,"methodKinds":["microsoft_authenticator"]}""";
        const string privileged = """{"accountEnabled":true,"userType":"Member","roleTemplateIds":["62e90394-69f5-4237-9190-012177145e10"],"assignment":"direct","methodKinds":["microsoft_authenticator"]}""";
        var facts = new SavedFacts([ordinary, admin], [], new Dictionary<(Guid, string), Observation>
        {
            [(ordinary.Id, "M365-001")] = Input(ordinary, "M365-001", user),
            [(admin.Id, "M365-001")] = Input(admin, "M365-001", user),
            [(admin.Id, "M365-002")] = Input(admin, "M365-002", privileged),
        });
        var before = JsonNode.Parse(new PolicyRules(new ContractSchemas()).DefaultConfiguration)!;
        before["activeCheckIds"] = new JsonArray("M365-001", "M365-002");
        before["checks"]!["M365-001"]!["assessmentMode"] = "informational";
        before["checks"]!["M365-002"]!["assessmentMode"] = "informational";
        var after = before.DeepClone();
        after["checks"]!["M365-001"]!["assessmentMode"] = "assessed";
        after["checks"]!["M365-002"]!["assessmentMode"] = "assessed";
        after["checks"]!["M365-002"]!["parameters"]!["phishingResistantRegistrationRequired"] = true;
        using var oldPolicy = JsonDocument.Parse(before.ToJsonString());
        using var newPolicy = JsonDocument.Parse(after.ToJsonString());
        var impact = PolicyImpact.Calculate(facts, oldPolicy.RootElement, newPolicy.RootElement, 4, new([], null), Now);
        Assert.Equal(3, impact.Pairs);
        Assert.Equal(0, impact.StalePairs);
        Assert.Equal(0, impact.After.Unknown);
        Assert.Equal(1, impact.After.Critical);
        Assert.Equal(2, impact.After.Pass);
        Assert.DoesNotContain(impact.Transitions, t => t.CheckId == "M365-002" && t.After == "unknown");
    }
}
