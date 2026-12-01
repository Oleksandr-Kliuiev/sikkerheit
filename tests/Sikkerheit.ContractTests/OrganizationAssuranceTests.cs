using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Contracts;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.ContractTests.Support;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Organizations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("worker")]
public sealed class OrganizationAssuranceTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    [Fact, Invariant("INV-236")]
    public async Task Another_organization_snapshot_is_rejected_before_facts_can_be_written()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync();
        var other = await host.OrganizationAsync("Other");
        var path = Path.Combine(Path.GetTempPath(), "assurance-test-" + Guid.NewGuid() + ".json");
        try
        {
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new { schemaVersion = "assurance-v1", organizationId = other,
                revision = "test", collectedAt = host.Clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ"), backup = (object?)null, mail = (object?)null }), Ct);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            await using var scope = await host.Scopes.OrganizationAsync(org, Ct);
            await Assert.ThrowsAsync<FormatException>(() => OrganizationAssuranceInputs.LoadAsync(scope,
                new AssuranceCustomerOptions { SnapshotFile = path }, new ContractSchemas(), host.Clock.GetUtcNow(), Ct));
            Assert.Empty(await scope.Db.Observations.Where(o => o.OrganizationId == org && o.CheckId == "SYS-005").ToListAsync(Ct));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Coverage_reports_an_unmapped_atera_device_and_isolates_organization_results()
    {
        await using var host = await ContractHost.StartAsync(postgres);
        var org = await host.OrganizationAsync(); var other = await host.OrganizationAsync("Other");
        var policy = await host.PolicyAsync(org);
        policy["checks"]!["SYS-004"]!["assessmentMode"] = "assessed";
        Assert.Equal(System.Net.HttpStatusCode.Created, (await host.PolicyRevisionAsync(org, policy, 1)).Status);
        var path = Path.Combine(Path.GetTempPath(), "assurance-inventory-" + Guid.NewGuid() + ".json");
        try
        {
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new { schemaVersion = "atera-readonly-inventory-v1",
                capturedAt = host.Clock.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ"), complete = true,
                customers = new[] { new { customerId = "42" } }, agents = new[] { new { agentId = "123", customerId = "42" } } }), Ct);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var options = new AssuranceOptions { Enabled = true, Customers = new() { [org] = new() { AteraCustomerId = "42", AteraInventoryFile = path } } };
            await new OrganizationAssuranceWorker(host.Scopes, options, new ContractSchemas(), host.Clock,
                NullLogger<OrganizationAssuranceWorker>.Instance).RunOnceAsync(Ct);
            await using (var scope = await host.Scopes.OrganizationAsync(org, Ct))
            {
                var observation = await scope.Db.Observations.SingleAsync(o => o.OrganizationId == org && o.CheckId == "SYS-004", Ct);
                var evidence = JsonNode.Parse(observation.Evidence!)!;
                Assert.Equal("unmapped", evidence["devices"]![0]!["agent"]!.GetValue<string>());
                Assert.Single(await scope.Db.Subjects.Where(s => s.OrganizationId == org && s.Type == "organization").ToListAsync(Ct));
                Assert.Equal("fail", (await scope.Db.Assessments.SingleAsync(a => a.OrganizationId == org && a.CheckId == "SYS-004", Ct)).Result);
                Assert.Single(await scope.Db.Findings.Where(f => f.OrganizationId == org && f.CheckId == "SYS-004").ToListAsync(Ct));
                var customer = options.Customers[org];
                customer.ExcludedAteraAgentIds["123"] = new("Out of workstation scope", host.Clock.GetUtcNow().AddDays(7));
                var excluded = await OrganizationAssuranceInputs.LoadAsync(scope, customer, new ContractSchemas(), host.Clock.GetUtcNow(), Ct);
                Assert.Empty(excluded["SYS-004"]!["devices"]!.AsArray());
                Assert.Single(excluded["SYS-004"]!["excludedDevices"]!.AsArray());
                customer.ExcludedAteraAgentIds["123"] = new("Expired", host.Clock.GetUtcNow().AddDays(-1));
                var restored = await OrganizationAssuranceInputs.LoadAsync(scope, customer, new ContractSchemas(), host.Clock.GetUtcNow(), Ct);
                Assert.Single(restored["SYS-004"]!["devices"]!.AsArray());
            }
            await using var isolated = await host.Scopes.OrganizationAsync(other, Ct);
            Assert.Empty(await isolated.Db.Observations.Where(o => o.OrganizationId == org && o.CheckId == "SYS-004").ToListAsync(Ct));
        }
        finally { File.Delete(path); }
    }
}

[Enforcement("schema")]
public sealed class AssuranceTemplateTests
{
    [Fact, Invariant("INV-237")]
    public void Portable_templates_reject_expected_customer_lists_and_restore_defaults_for_older_policies()
    {
        var schemas = new ContractSchemas();
        var defaults = JsonNode.Parse(TestPolicy.AllChecks)!;
        var schema = schemas.Api.GetProperty("components").GetProperty("schemas").GetProperty("PolicyTemplateContent")
            .GetProperty("oneOf").EnumerateArray().Single(b => b.GetProperty("properties").GetProperty("scope").GetProperty("const").GetString() == "all");
        var content = new JsonObject { ["scope"] = "all", ["activeCheckIds"] = new JsonArray(), ["checks"] = new JsonObject() };
        var protectedParameters = new Dictionary<string, string[]>
        {
            ["M365-002"] = ["privilegedRoleTemplateIds"], ["M365-006"] = ["allowedPermissionGrantPolicies"],
            ["WIN-003"] = ["approvedProviders", "defenderApproved"], ["WIN-005"] = ["approvedFirewallProviders"],
            ["WIN-008"] = ["allowedDomainRids", "allowedSids"], ["WIN-016"] = ["catalog"], ["M365-009"] = ["expectedEntraDeviceIds"],
            ["M365-011"] = ["allowedApplicationIds"], ["SYS-005"] = ["expectedWorkloadIds", "declaredWorkloads"], ["SYS-006"] = ["expectedWorkloadIds"],
            ["SYS-007"] = ["expectedMailboxIds", "allowedForwardingMailboxIds"], ["SYS-008"] = ["expectedMailboxIds", "allowedSmtpMailboxIds"], ["SYS-009"] = ["expectedDomains"],
            ["SYS-004"] = ["ateraCustomerId"],
        };
        foreach (var member in schema.GetProperty("properties").GetProperty("checks").GetProperty("properties").EnumerateObject())
        {
            var check = defaults["checks"]![member.Name]!.DeepClone().AsObject(); check.Remove("notApplicableEditionIds");
            foreach (var name in protectedParameters.GetValueOrDefault(member.Name) ?? []) check["parameters"]!.AsObject().Remove(name);
            content["checks"]![member.Name] = check;
        }
        content["activeCheckIds"] = new JsonArray(defaults["activeCheckIds"]!.AsArray().Where(v => content["checks"]!.AsObject()
            .ContainsKey(v!.GetValue<string>())).Select(v => v!.DeepClone()).ToArray());
        Assert.Empty(schemas.ValidateComponent("PolicyTemplateContent", JsonSerializer.SerializeToElement(content)));
        var old = defaults.DeepClone(); old["checks"]!.AsObject().Remove("SYS-005");
        var merged = PolicyTemplateContent.Merge(schemas, JsonSerializer.SerializeToElement(old), JsonSerializer.SerializeToElement(content), "Test");
        Assert.Empty(merged.GetProperty("checks").GetProperty("SYS-005").GetProperty("parameters").GetProperty("expectedWorkloadIds").EnumerateArray());
        content["checks"]!["SYS-005"]!["parameters"]!["expectedWorkloadIds"] = new JsonArray("other-client-workload");
        Assert.NotEmpty(schemas.ValidateComponent("PolicyTemplateContent", JsonSerializer.SerializeToElement(content)));
    }
}
