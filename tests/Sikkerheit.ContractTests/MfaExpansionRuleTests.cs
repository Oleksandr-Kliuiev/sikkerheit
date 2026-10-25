using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class MfaExpansionRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static JsonNode Policy() => JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
    private static RuleOutcome Run(string id, JsonNode evidence, Action<JsonNode>? edit = null, bool informational = false)
    {
        var policy = Policy(); policy["checks"]![id]!["assessmentMode"] = informational ? "informational" : "assessed";
        edit?.Invoke(policy);
        var config = JsonSerializer.SerializeToElement(policy);
        var input = new RuleInput(id, "test", "collected", JsonSerializer.SerializeToElement(evidence), null, DateTimeOffset.UtcNow);
        return RuleEngine.Evaluate(input, id, config);
    }

    [Theory, Invariant("INV-238")]
    [InlineData("microsoft_authenticator")] [InlineData("phone")] [InlineData("software_oath")] [InlineData("external")]
    public void Ordinary_registered_mfa_does_not_satisfy_phishing_resistant_registration(string method)
    {
        var e = Admin(method);
        Assert.Equal("pass", Run("M365-002", e).Result); // Existing policy keeps its behavior.
        Assert.Equal("fail", Run("M365-002", e, RequireRegistration).Result);
        Assert.Null(Run("M365-002", e, RequireRegistration, true).Result);
    }

    [Theory]
    [InlineData("fido2")] [InlineData("windows_hello_for_business")] [InlineData("platform_credential")]
    public void Registration_readiness_does_not_claim_sign_in_enforcement(string method)
    {
        var result = Run("M365-002", Admin(method), RequireRegistration);
        Assert.Equal("pass", result.Result); Assert.Equal("m365-002.registration.phishing_resistant", result.Explanation);
        Assert.Equal("unknown", Run("M365-002", Admin("other"), RequireRegistration).Result);
    }

    private static void RequireRegistration(JsonNode p) => p["checks"]!["M365-002"]!["parameters"]!["phishingResistantRegistrationRequired"] = true;
    private static JsonNode Admin(string method) => JsonSerializer.SerializeToNode(new { accountEnabled = true, userType = "Member",
        roleTemplateIds = new[] { "62e90394-69f5-4237-9190-012177145e10" }, assignment = "direct", methodKinds = new[] { method } })!;

    [Fact, Invariant("INV-239")]
    public void Conditional_access_diagnostics_are_unknown_not_proof_of_a_password_only_sign_in()
    {
        var policy = JsonNode.Parse("""{"policyId":"11111111-1111-4111-8111-111111111111","state":"enabled","allUsers":true,"allApplications":true,"excludedApplications":0,"conditions":[],"excludedUsersOutsidePolicy":1,"unresolvedExclusions":0,"allClientAppTypes":true,"grantOperator":"AND","grantControls":["mfa"],"authStrengthRequiresMfa":null,"scopeDiagnostics":{"excludedPrivilegedRoleTemplateIds":["62e90394-69f5-4237-9190-012177145e10"],"includedGroupCount":1,"emptyIncludedGroupCount":1,"unresolvedIncludedGroupCount":0}}""")!;
        var e = new JsonObject { ["securityDefaults"] = "disabled", ["conditionalAccess"] = "available", ["perUserMfa"] = null, ["mfaPolicies"] = new JsonArray(policy) };
        var result = Run("M365-003", e);
        Assert.Equal("unknown", result.Result); Assert.Equal("enforcement_unconfirmed", result.ReasonCode);
        Assert.Equal("1", result.Arguments!["excludedRoles"]); Assert.Equal("1", result.Arguments["emptyGroups"]);
        policy["state"] = "disabled"; Assert.Null(Run("M365-003", e).Arguments);
    }

    [Fact]
    public void Existing_revisions_without_the_new_requirement_remain_valid()
    {
        var policy = Policy();
        policy["checks"]!["M365-002"]!["parameters"]!.AsObject().Remove("phishingResistantRegistrationRequired");
        Assert.Empty(Schemas.ValidateComponent("PolicyConfiguration", JsonSerializer.SerializeToElement(policy)));
        PolicyRules.Validate(JsonSerializer.SerializeToElement(policy));
        policy["checks"]!["M365-002"]!["parameters"]!["phishingResistantRegistrationRequired"] = "true";
        Assert.NotEmpty(Schemas.ValidateComponent("PolicyConfiguration", JsonSerializer.SerializeToElement(policy)));
    }

    [Theory]
    [InlineData("nb")] [InlineData("nn")] [InlineData("en")]
    public void Registration_explanations_are_localized_without_claiming_enforcement(string language)
    {
        foreach (var method in new[] { "fido2", "microsoft_authenticator" })
        {
            var result = Run("M365-002", Admin(method), RequireRegistration);
            var text = Texts.Explanation(JsonSerializer.Serialize(new { explanation = result.Explanation, arguments = result.Arguments }), language);
            Assert.DoesNotContain("m365-002.", text);
            Assert.DoesNotContain("{", text);
            Assert.NotEmpty(text);
        }
    }
}
