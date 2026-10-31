using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class ReleaseCatalogCoverageTests
{
    [Fact]
    public void Verified_month_does_not_prove_that_branch_history_is_complete()
    {
        // Characterize the current behavior; this does not approve a partial catalog for use.
        var first = new CatalogRelease(19045, 6456, "5066791", "security_monthly", "2025-10", true);
        var september = new CatalogRelease(19045, 7725, "5122878", "security_monthly", "2026-09", true);
        var october = new CatalogRelease(19045, 7807, "5126657", "security_monthly", "2026-10", true);
        var partial = Evaluate(new([first, october], "2026-10"));
        var moreComplete = Evaluate(new([first, september, october], "2026-10"));

        Assert.Equal(("unknown", "partial_data"), (partial.Outcome.Result, partial.Outcome.ReasonCode));
        Assert.Equal(("unknown", "partial_data"), (moreComplete.Outcome.Result, moreComplete.Outcome.ReasonCode));
        Assert.Null(partial.Evidence!["monthsBehind"]);
        Assert.Null(moreComplete.Evidence!["monthsBehind"]);

    }

    [Fact]
    public void Historical_esu_releases_are_counted_even_when_entitlement_is_unknown()
    {
        // The inventory contains no ESU entitlement. The engine must not count catalog months without qualification.
        var releases = new[]
        {
            new CatalogRelease(19045, 6456, "5066791", "security_monthly", "2025-10", true),
            new CatalogRelease(19045, 6466, "5071959", "nonsecurity_oob", "2025-10", false),
            new CatalogRelease(19045, 6575, "5068781", "security_monthly", "2025-11", true),
            new CatalogRelease(19045, 6691, "5071546", "security_monthly", "2025-12", true),
            new CatalogRelease(19045, 6809, "5073724", "security_monthly", "2026-01", true),
            new CatalogRelease(19045, 6937, "5075912", "security_monthly", "2026-02", true),
            new CatalogRelease(19045, 7058, "5078885", "security_monthly", "2026-03", true),
            new CatalogRelease(19045, 7184, "5082200", "security_monthly", "2026-04", true),
            new CatalogRelease(19045, 7291, "5087544", "security_monthly", "2026-05", true),
            new CatalogRelease(19045, 7417, "5094127", "security_monthly", "2026-06", true),
            new CatalogRelease(19045, 7548, "5099539", "security_monthly", "2026-07", true),
            new CatalogRelease(19045, 7663, "5120249", "security_monthly", "2026-08", true),
            new CatalogRelease(19045, 7725, "5122878", "security_monthly", "2026-09", true),
            new CatalogRelease(19045, 7807, "5126657", "security_monthly", "2026-10", true),
        };
        var result = Evaluate(new(releases, "2026-10"));
        Assert.Equal("2025-10", result.Evidence!["deviceSecurityMonth"]!.GetValue<string>());
        Assert.Null(result.Evidence["monthsBehind"]);
        Assert.Equal(("unknown", "partial_data"), (result.Outcome.Result, result.Outcome.ReasonCode));
    }

    [Fact]
    public void Qualified_coverage_allows_precise_assessment_but_missing_esu_does_not()
    {
        var actor = Guid.Parse("11111111-1111-1111-1111-111111111111");
        var device = Guid.Parse("22222222-2222-2222-2222-222222222222");
        var now = new DateTimeOffset(2026, 10, 28, 0, 0, 0, TimeSpan.Zero);
        var september = new DateTimeOffset(2026, 9, 8, 0, 0, 0, TimeSpan.Zero);
        var october = new DateTimeOffset(2026, 10, 13, 0, 0, 0, TimeSpan.Zero);
        var catalog = new ReleaseCatalogView([
            new CatalogRelease(19045, 7725, "5122878", "security_monthly", "2026-09", true, september),
            new CatalogRelease(19045, 7807, "5126657", "security_monthly", "2026-10", true, october),
        ], "2026-10");
        PatchCoverageMonth[] months = [
            new(19045, "2026-09", "5122878", false, actor, now.AddDays(-1), "fixture"),
            new(19045, "2026-10", "5126657", true, actor, now.AddDays(-1), "fixture"),
        ];
        using var inventory = JsonDocument.Parse("""{"editionId":"Professional","displayVersion":"22H2","build":19045,"ubr":7725,"architecture":"x64"}""");
        using var parameters = JsonDocument.Parse("""{"graceDays":14,"criticalBehindMonths":2}""");
        var missing = ServerRules.PatchLevel(inventory.RootElement, catalog, parameters.RootElement, now,
            new PatchQualification(device, months, []));
        Assert.Equal(("unknown", "partial_data", "sys-003.unknown.esu"),
            (missing.Outcome.Result, missing.Outcome.ReasonCode, missing.Outcome.Explanation));
        var proof = new PatchEsuEvidence(device, september, now.AddDays(1), actor, now.AddDays(-1), "fixture");
        var qualified = ServerRules.PatchLevel(inventory.RootElement, catalog, parameters.RootElement, now,
            new PatchQualification(device, months, [proof]));
        Assert.Equal(("fail", "warning", 1), (qualified.Outcome.Result, qualified.Outcome.Severity,
            qualified.Evidence!["monthsBehind"]!.GetValue<int>()));
        var wrongDevice = proof with { DeviceId = Guid.NewGuid() };
        var denied = ServerRules.PatchLevel(inventory.RootElement, catalog, parameters.RootElement, now,
            new PatchQualification(device, months, [wrongDevice]));
        Assert.Equal("unknown", denied.Outcome.Result);
    }

    private static ServerOutcome Evaluate(ReleaseCatalogView catalog)
    {
        using var inventory = JsonDocument.Parse("""{"editionId":"Professional","displayVersion":"22H2","build":19045,"ubr":6466,"architecture":"x64"}""");
        using var parameters = JsonDocument.Parse("""{"graceDays":14,"criticalBehindMonths":2}""");
        return ServerRules.PatchLevel(inventory.RootElement, catalog, parameters.RootElement,
            new DateTimeOffset(2026, 10, 28, 0, 0, 0, TimeSpan.Zero));
    }
}
