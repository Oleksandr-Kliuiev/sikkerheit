using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.Operations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("portal_api")]
public sealed class ExternalChecksPortalInvariantTests(PostgresFixture postgres)
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Invariant("INV-284")]
    public async Task Operator_cannot_supply_provenance_or_raw_scanner_payload(bool provenance)
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var body = f.Report();
        if (provenance) body["sourceKind"] = "managed_runner";
        else body["checks"]![0]!["facts"]!["rawResponse"] = "secret";
        var denied = await f.ImportAsync(body);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "schema_violation"), (denied.Status, denied.Code));
        Assert.DoesNotContain("secret", denied.Body.GetRawText());
    }

    [Fact]
    [Invariant("INV-285")]
    public async Task Different_bytes_cannot_replace_a_committed_operator_receipt()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var body = f.Report();
        var receipt = await f.ImportAsync(body);
        Assert.Equal(HttpStatusCode.OK, receipt.Status);
        var replay = await f.ImportAsync(body);
        Assert.True(replay.Body.GetProperty("replayed").GetBoolean());
        Assert.Equal(receipt.Body.GetProperty("digest").GetString(), replay.Body.GetProperty("digest").GetString());
        body["checks"]![0]!["facts"]!["lookupCount"] = 1;
        var conflict = await f.ImportAsync(body);
        Assert.Equal((HttpStatusCode.Conflict, "idempotency_conflict"), (conflict.Status, conflict.Code));
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("retired")]
    [InlineData("expired")]
    [InlineData("quarantined")]
    [Invariant("INV-286")]
    public async Task Inactive_authorization_never_accepts_a_first_receipt(string state)
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var json = f.Report().ToJsonString();
        if (state == "revoked")
            Assert.Equal(HttpStatusCode.OK, (await f.Admin.PostAsync(f.Path + $"/scopes/{f.Scope}/revisions/1/revoke", new { })).Status);
        else if (state == "retired")
            Assert.Equal(HttpStatusCode.OK, (await f.Admin.PostAsync(f.Path + $"/assets/{f.Asset}/retire", new { }, ifMatch: "\"1\"")).Status);
        else if (state == "expired") f.Factory.Clock.Set(f.Factory.Clock.GetUtcNow().AddDays(2));
        else
        {
            var replay = await f.Factory.Services.GetRequiredService<RestoreReplay>().RunAsync(
                new RestoreOptions(f.Factory.Clock.GetUtcNow().AddMinutes(-5), Drill: true), TestContext.Current.CancellationToken);
            Assert.True(replay.Verification.Passed);
        }
        var tech = await StaffClient.SignInAsync(f.Factory, "Technician");
        var denied = await tech.SendAsync(HttpMethod.Post, f.Path + $"/runs/{f.Run}/operator-report", json, null);
        Assert.Equal((HttpStatusCode.UnprocessableEntity, "validation_failed"), (denied.Status, denied.Code));
    }
}
