using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class ServiceCoverageTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-30T12:00:00Z");
    private static JsonElement Policy(bool active)
    {
        var p = JsonNode.Parse(new PolicyRules(new ContractSchemas()).DefaultConfiguration)!;
        foreach (var id in ServiceControls.Sources.Keys)
        {
            p["checks"]![id]!["assessmentMode"] = "assessed";
            if (active) p["activeCheckIds"]!.AsArray().Add(id);
        }
        return JsonSerializer.SerializeToElement(p);
    }

    [Theory]
    [InlineData("https", 8)][InlineData("http", 3)][InlineData("ssh", 1)]
    [InlineData("tls", 5)][InlineData("smtp_starttls", 5)][InlineData("imap_starttls", 5)]
    public void Only_applicable_explicitly_active_controls_enter_the_service_denominator(string service, int expected)
    {
        var subject = new CoverageSubject(Guid.NewGuid(), "service", Guid.NewGuid().ToString("D"), "service.example:443", true, ServiceKind: service);
        var latest = new Dictionary<(Guid, string), LatestAssessment>();
        Assert.Equal(0, Coverage.Compute(Policy(false), 1, [subject], latest, null, Now).Pairs);
        var coverage = Coverage.Compute(Policy(true), 1, [subject], latest, null, Now);
        Assert.Equal(expected, coverage.Pairs); Assert.Equal(expected, coverage.NoData);
        Assert.All(coverage.Rows, row => Assert.True(ServiceControls.Applies(row.CheckId, service)));
    }

    [Fact]
    public void Preview_uses_server_asset_service_kind_instead_of_missing_scanner_output_or_device_defaults()
    {
        var key = Guid.NewGuid().ToString("D"); var subject = new Subject
        { Id = Guid.NewGuid(), OrganizationId = Guid.NewGuid(), Type = "service", Key = key, FirstSeenAt = Now, LastSeenAt = Now };
        var facts = new SavedFacts([subject], [], new Dictionary<(Guid, string), Observation>())
        { ServiceKinds = new Dictionary<string, string> { [key] = "ssh" } };
        var selected = Catalog.Checks.Where(check => facts.Applies(subject, check)).Select(c => c.CheckId).ToArray();
        Assert.Equal(["SSH-001"], selected);
        Assert.False(facts.Applies(subject, Catalog.Checks.Single(c => c.CheckId == "TLS-001")));
        Assert.False(facts.Applies(subject, Catalog.Checks.Single(c => c.CheckId == "WEB-001")));
    }
}
