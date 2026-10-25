using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.Config;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Tests;

public sealed class ParserFuzzTests
{
    [Fact]
    public void Bounded_generated_plists_and_Unicode_versions_never_escape_or_fabricate_a_receipt()
    {
        var random = new Random(20261023);
        for (var n = 0; n < 1000; n++)
        {
            var payload = new string(Enumerable.Range(0, random.Next(0, 300)).Select(_ => (char)random.Next(0, 65536)).ToArray());
            var result = MacSecurityFacts.Receipt(new(0, "<plist><dict><key>pkg-version</key><string>" + payload + "</string></dict></plist>"));
            if (result.Version is not null) Assert.All(result.Version, c => Assert.True(char.IsAsciiDigit(c) || c == '.'));
            Assert.Null(result.At);
            _ = AgentVersion.Compare(payload, "0.3.3");
        }
        foreach (var payload in new[] {
            new string('x', 65537),
            "<plist>" + string.Concat(Enumerable.Repeat("<dict>", 1000)) + string.Concat(Enumerable.Repeat("</dict>", 1000)) + "</plist>",
            "<!DOCTYPE plist [<!ENTITY x SYSTEM 'file:///no-such-sikkerheit-secret'>]><plist><dict><key>pkg-version</key><string>&x;</string></dict></plist>",
            "<plist><dict><key>install-time</key><integer>9223372036854775807</integer></dict></plist>",
            "<plist><dict><key>install-time</key><integer>-1</integer></dict></plist>" })
        {
            var result = MacSecurityFacts.Receipt(new(0, payload));
            Assert.Null(result.Version); Assert.Null(result.At);
        }
    }

    [Fact]
    public async Task An_overflowing_minimum_version_rejects_the_whole_configuration_and_preserves_the_previous_one()
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var previous = f.Engine.Configuration;
        f.Server.ConfigurationOverrides["minimumAgentVersion"] = "9999999999999999999999999999.0.0";
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.Equal(previous, f.Engine.Configuration);
        Assert.True(f.State.GetBool(Sikkerheit.Agent.Storage.StateKeys.ConfigRejected));
    }

    [Fact]
    public async Task Integral_exponent_values_in_a_valid_configuration_are_accepted()
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        f.Server.ConfigurationOverrides["configSchemaVersion"] = JsonNode.Parse("2e0");
        f.Server.ConfigurationOverrides["policyVersion"] = JsonNode.Parse("3.0");
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.Equal(3, f.Engine.Configuration!.PolicyVersion);
        Assert.False(f.State.GetBool(Sikkerheit.Agent.Storage.StateKeys.ConfigRejected));
    }

    [Theory]
    [InlineData("policyVersion", "2147483648")]
    [InlineData("lastAcceptedSequence", "1e999")]
    [InlineData("lastAcceptedSequence", "9223372036854775808")]
    [InlineData("serverTime", "\"9999-99-99T25:00:00Z\"")]
    public async Task Unsupported_numeric_and_date_values_preserve_the_previous_configuration(string field, string raw)
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var previous = f.Engine.Configuration;
        f.Server.ConfigurationOverrides[field] = JsonNode.Parse(raw);
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.Equal(previous, f.Engine.Configuration);
        Assert.True(f.State.GetBool(Sikkerheit.Agent.Storage.StateKeys.ConfigRejected));
    }
}
