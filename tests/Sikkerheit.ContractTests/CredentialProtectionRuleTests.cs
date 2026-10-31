using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;

namespace Sikkerheit.ContractTests;

[Enforcement("evaluator")]
public sealed class CredentialProtectionRuleTests
{
    private static readonly ContractSchemas Schemas = new();
    private static RuleOutcome Run(bool? running, bool? wdigest, string mode = "uefi_lock", bool informational = false,
        bool clockInconsistent = false, bool requireLsa = true, bool requireWdigest = true)
    {
        var policy = JsonNode.Parse(new PolicyRules(Schemas).DefaultConfiguration)!;
        var check = policy["checks"]!["WIN-025"]!;
        check["assessmentMode"] = informational ? "informational" : "assessed";
        check["parameters"]!["requireLsaProtection"] = requireLsa;
        check["parameters"]!["requireWdigestDisabled"] = requireWdigest;
        var evidence = JsonSerializer.SerializeToElement(new { scope = "machine", lsaProtectionMode = mode,
            lsaProtectionRunning = running, wdigestUseLogonCredential = wdigest });
        return WindowsRules.Evaluate(new("WIN-025", "device", "collected", evidence, null, DateTimeOffset.UtcNow), "WIN-025",
            JsonSerializer.SerializeToElement(policy), new(clockInconsistent, new Dictionary<string, RuleInput>(), null));
    }

    [Fact, Invariant("INV-297")]
    public void Configured_lsa_and_unknown_runtime_never_prove_protection()
    {
        Assert.Equal("unknown", Run(null, false).Result);
        Assert.Equal("unmapped_state", Run(null, false).ReasonCode);
        Assert.Equal("unknown", Run(true, null).Result);
    }

    [Theory]
    [InlineData(true, false, "pass")]
    [InlineData(false, false, "fail")]
    [InlineData(true, true, "fail")]
    [InlineData(null, true, "fail")]
    [InlineData(false, null, "fail")]
    [InlineData(null, null, "unknown")]
    public void A_measured_failure_survives_an_unknown_neighbour_and_only_measured_compliance_passes(bool? running, bool? wdigest, string result) =>
        Assert.Equal(result, Run(running, wdigest).Result);

    [Fact]
    public void Runtime_protection_can_be_measured_even_without_an_explicit_registry_setting() =>
        Assert.Equal("pass", Run(true, false, "not_configured").Result);

    [Fact]
    public void Informational_mode_and_clock_errors_cannot_create_assessed_success()
    {
        Assert.Null(Run(false, true, informational: true).Result);
        Assert.Equal("clock_inconsistent", Run(true, false, clockInconsistent: true).ReasonCode);
        Assert.Equal("unknown", Run(true, false, requireLsa: false, requireWdigest: false).Result);
        Assert.Equal("pass", Run(null, false, requireLsa: false).Result);
    }
}
