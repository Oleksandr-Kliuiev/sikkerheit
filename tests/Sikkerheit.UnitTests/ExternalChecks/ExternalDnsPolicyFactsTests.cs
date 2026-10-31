using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalDnsPolicyFactsTests
{
    private static readonly ContractSchemas Schemas = new();
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-29T12:00:00Z");

    private static (ExternalReportBinding Binding, JsonObject Report) Report(string check, string extra)
    {
        var b = new ExternalReportBinding(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, 1,
            "checkdmarc", "6.0.4", new string('a', 64), "sha256:" + new string('b', 64), [check], Now.AddHours(-1), Now.AddHours(1));
        var facts = check == "spf" ? """{"recordPresent":true,"valid":true,"lookupCount":0,"allAction":"fail"}"""
            : """{"recordPresent":true,"valid":true,"policy":"reject","subdomainPolicy":null}""";
        var value = JsonNode.Parse(facts)!.AsObject();
        if (extra != "omitted") value[check == "spf" ? "authorization" : "legacyPercentage"] = JsonNode.Parse(extra);
        return (b, new JsonObject
        {
            ["schemaVersion"] = "sikkerheit-external-result-v1", ["organizationId"] = b.OrganizationId,
            ["runId"] = b.RunId, ["assetId"] = b.AssetId, ["scopeRevision"] = 1, ["profileRevision"] = 1,
            ["adapter"] = b.Adapter, ["toolVersion"] = b.ToolVersion, ["toolSha256"] = b.ToolSha256,
            ["rulesRevision"] = b.RulesRevision, ["startedAt"] = "2026-10-29T11:00:00Z", ["completedAt"] = "2026-10-29T11:01:00Z",
            ["state"] = "completed", ["checks"] = new JsonArray(new JsonObject
            {
                ["checkId"] = check, ["status"] = "observed", ["reasonCode"] = null, ["facts"] = value,
            }),
        });
    }

    [Theory]
    [InlineData("spf", "omitted")]
    [InlineData("spf", "null")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":0,"ipv6PassPrefixMinimum":128}""")]
    [InlineData("spf", """{"complete":false,"ipv4PassPrefixMinimum":24,"ipv6PassPrefixMinimum":null}""")]
    [InlineData("dmarc", "omitted")]
    [InlineData("dmarc", "null")]
    [InlineData("dmarc", """{"valid":true,"value":0}""")]
    [InlineData("dmarc", """{"valid":true,"value":100}""")]
    [InlineData("dmarc", """{"valid":false,"value":null}""")]
    public void New_and_legacy_facts_match_both_intake_and_embedded_contract(string check, string extra)
    {
        var (binding, report) = Report(check, extra);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
        Assert.Empty(Schemas.ValidateComponent("ExternalReport", JsonDocument.Parse(bytes).RootElement));
        Assert.True(ExternalReports.Validate(bytes, binding, Now).Coverage.Complete);
    }

    [Theory]
    [InlineData("spf", """{"complete":null,"ipv4PassPrefixMinimum":0,"ipv6PassPrefixMinimum":128}""")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":33,"ipv6PassPrefixMinimum":0}""")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":0,"ipv6PassPrefixMinimum":129}""")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":-1,"ipv6PassPrefixMinimum":null}""")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":null}""")]
    [InlineData("spf", """{"complete":true,"ipv4PassPrefixMinimum":24,"ipv6PassPrefixMinimum":64,"rawAddresses":["secret"]}""")]
    [InlineData("dmarc", """{"valid":true,"value":101}""")]
    [InlineData("dmarc", """{"valid":true,"value":null}""")]
    [InlineData("dmarc", """{"valid":false,"value":100}""")]
    [InlineData("dmarc", """{"valid":null,"value":null}""")]
    [InlineData("dmarc", """{"valid":true,"value":25,"record":"secret"}""")]
    public void Malformed_or_raw_policy_details_are_rejected_by_both_boundaries(string check, string extra)
    {
        var (binding, report) = Report(check, extra);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
        Assert.NotEmpty(Schemas.ValidateComponent("ExternalReport", JsonDocument.Parse(bytes).RootElement));
        Assert.Equal("invalid_report", Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(bytes, binding, Now)).Code);
    }
}
