using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>Deterministic generated cases with recorded seeds, beyond individual example assertions.</summary>
public sealed class GeneratedRulePropertiesTests
{
    private static readonly string Defaults = TestPolicy.AllChecks;
    private static readonly DateTimeOffset Now = new(2026, 10, 23, 10, 0, 0, TimeSpan.Zero);
    private static JsonElement Json(JsonNode value) => JsonSerializer.SerializeToElement(value);

    [Fact]
    public void Missing_or_unavailable_observations_never_produce_a_pass_for_any_check()
    {
        var random = new Random(24201023);
        foreach (var definition in Catalog.Checks)
        for (var n = 0; n < 20; n++)
        {
            var policy = JsonNode.Parse(Defaults)!;
            var id = definition.CheckId;
            policy["checks"]![id]!["assessmentMode"] = n % 2 == 0 ? "assessed" : "informational";
            var input = n < 10 ? null : new RuleInput(id, "subject", "unavailable", null,
                new[] { "permission_denied", "temporary_error", "unsupported_os" }[random.Next(3)], Now);
            var config = Json(policy);
            var outcome = id.StartsWith("WIN-", StringComparison.Ordinal)
                ? WindowsRules.Evaluate(input, id, config, new(false, new Dictionary<string, RuleInput>(), null))
                : id.StartsWith("MAC-", StringComparison.Ordinal) ? MacRules.Evaluate(input, id, config, false)
                : RuleEngine.Evaluate(input, id, config);
            Assert.NotEqual("pass", outcome.Result);
        }
    }

    [Theory]
    [InlineData("WIN-001")]
    [InlineData("MAC-001")]
    public void Raising_disk_thresholds_cannot_improve_a_result(string id)
    {
        var random = new Random(20261023);
        for (var n = 0; n < 1000; n++)
        {
            var free = random.NextInt64(0, 200L * 1073741824);
            var loose = JsonNode.Parse(Defaults)!;
            loose["checks"]![id]!["assessmentMode"] = "assessed";
            var strict = loose.DeepClone();
            foreach (var key in new[] { "warnFreeBytes", "criticalFreeBytes" })
                strict["checks"]![id]!["parameters"]![key] = loose["checks"]![id]!["parameters"]![key]!.GetValue<long>() * 2;
            var evidence = JsonNode.Parse("""{"totalBytes":1073741824000,"freeBytes":0,"driveType":"fixed","fileSystem":"APFS","isOsVolume":true}""")!;
            evidence["freeBytes"] = free;
            var input = new RuleInput(id, "disk", "collected", Json(evidence), null, Now);
            RuleOutcome Run(JsonNode policy) => id == "MAC-001" ? MacRules.Evaluate(input, id, Json(policy), false)
                : WindowsRules.Evaluate(input, id, Json(policy), new(false, new Dictionary<string, RuleInput>(), null));
            Assert.True(Rank(Run(strict)) >= Rank(Run(loose)), $"seed=20261023 case={n} free={free}");
        }
    }

    [Fact]
    public void Tightening_screen_lock_limits_cannot_improve_a_result()
    {
        var random = new Random(241);
        for (var n = 0; n < 1000; n++)
        {
            var loose = JsonNode.Parse(Defaults)!;
            loose["checks"]!["MAC-009"]!["assessmentMode"] = "assessed";
            var strict = loose.DeepClone();
            strict["checks"]!["MAC-009"]!["parameters"]!["maxLockSeconds"] = 450;
            strict["checks"]!["MAC-009"]!["parameters"]!["maxPasswordDelaySeconds"] = 30;
            var e = JsonNode.Parse("""{"scope":"console_user","passwordRequired":true,"passwordDelaySeconds":0,"maxDisplayIdleSeconds":0,"screenSaverIdleSeconds":0,"powerProfilesComplete":true}""")!;
            e["passwordDelaySeconds"] = random.Next(0, 120); e["maxDisplayIdleSeconds"] = random.Next(1, 1800);
            e["screenSaverIdleSeconds"] = random.Next(0, 1800);
            var input = new RuleInput("MAC-009", "device", "collected", Json(e), null, Now);
            Assert.True(Rank(MacRules.Evaluate(input, "MAC-009", Json(strict), false)) >=
                Rank(MacRules.Evaluate(input, "MAC-009", Json(loose), false)), $"seed=241 case={n}");
        }
    }

    private static int Rank(RuleOutcome result) => result.Result == "pass" ? 0 : result.Result == "unknown" ? 1
        : result.Severity == "critical" ? 3 : 2;
}
