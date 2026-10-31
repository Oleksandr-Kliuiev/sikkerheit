using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

[Enforcement("portal_api")]
public sealed class ExternalChecksRateInvariantTests(PostgresFixture postgres)
{
    [Fact]
    [Invariant("INV-288")]
    public async Task Api_throttles_before_body_processing_with_retry_after_and_keeps_staff_partitions_separate()
    {
        await using var f = await ExternalApiFixture.CreateAsync(postgres);
        var reader = await StaffClient.SignInAsync(f.Factory, "Reader");
        var limits = f.Factory.Services.GetRequiredService<ExternalRequestLimits>();
        Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync(f.Path + "/runs", "ExternalRunPage")).Status);
        for (var i = 1; i < ExternalRequestLimits.StaffReadsPerMinute; i++) limits.Hit(reader.EntraUserId, f.Org, false);
        var denied = await reader.DownloadAsync(f.Path + "/runs");
        Assert.Equal((HttpStatusCode.TooManyRequests, "rate_limited"), (denied.Status, denied.Code));
        Assert.InRange(int.Parse(denied.Headers["Retry-After"], System.Globalization.CultureInfo.InvariantCulture), 1, 60);
        Assert.Equal(HttpStatusCode.OK, (await f.Admin.GetAsync(f.Path + "/runs", "ExternalRunPage")).Status);
        var tech = await StaffClient.SignInAsync(f.Factory, "Technician");
        Assert.Equal(HttpStatusCode.Created, (await tech.PostAsync(f.Path + "/runs",
            new { id = f.Run, scopeId = f.Scope, scopeRevision = 1 }, "ExternalRun")).Status);
        for (var i = 1; i < ExternalRequestLimits.StaffWritesPerMinute; i++) limits.Hit(tech.EntraUserId, f.Org, true);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await tech.PostAsync(f.Path + "/runs", new { malformed = true })).Status);
        Assert.Equal(4, (await f.AuditAsync()).Length);
    }
}
