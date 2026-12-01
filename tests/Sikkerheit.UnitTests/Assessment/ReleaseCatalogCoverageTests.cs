using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

/// <summary>
/// SYS-003 on Microsoft's own release data, put into effect by the service (owner decision 2026-12-01): no attestation per branch
/// and month and no ESU evidence — a PC is up to date, behind or unknown by its build and the catalog alone.
/// </summary>
public sealed class ReleaseCatalogCoverageTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 28, 0, 0, 0, TimeSpan.Zero);

    private static readonly CatalogRelease[] Windows10 =
    [
        new(19045, 6456, "5066791", "security_monthly", "2025-10", true),
        new(19045, 6466, "5071959", "nonsecurity_oob", "2025-10", false),
        new(19045, 6575, "5068781", "security_monthly", "2025-11", true),
        new(19045, 6691, "5071546", "security_monthly", "2025-12", true),
        new(19045, 6809, "5073724", "security_monthly", "2026-01", true),
        new(19045, 6937, "5075912", "security_monthly", "2026-02", true),
        new(19045, 7058, "5078885", "security_monthly", "2026-03", true),
        new(19045, 7184, "5082200", "security_monthly", "2026-04", true),
        new(19045, 7291, "5087544", "security_monthly", "2026-05", true),
        new(19045, 7417, "5094127", "security_monthly", "2026-06", true),
        new(19045, 7548, "5099539", "security_monthly", "2026-07", true),
        new(19045, 7663, "5120249", "security_monthly", "2026-08", true),
        new(19045, 7725, "5122878", "security_monthly", "2026-09", true),
        new(19045, 7807, "5126657", "security_monthly", "2026-10", true),
    ];

    [Fact]
    public void An_up_to_date_pc_passes_without_any_attestation()
    {
        var result = Evaluate(7807, new(Windows10, "2026-10"));
        Assert.Equal("pass", result.Outcome.Result);
        Assert.Equal(0, result.Evidence!["monthsBehind"]!.GetValue<int>());
    }

    [Fact]
    public void A_pc_one_month_behind_is_a_warning_with_the_missing_update()
    {
        var result = Evaluate(7725, new(Windows10, "2026-10"));
        Assert.Equal(("fail", "warning"), (result.Outcome.Result, result.Outcome.Severity));
        Assert.Equal(1, result.Evidence!["monthsBehind"]!.GetValue<int>());
        Assert.Equal("5126657", result.Evidence["missingKb"]!.GetValue<string>());
    }

    [Fact]
    public void A_windows_10_pc_without_esu_updates_falls_behind_by_itself()
    {
        // Out-of-band release of October 2025 on top of the last update before ESU: twelve monthly updates are missing.
        var result = Evaluate(6466, new(Windows10, "2026-10"));
        Assert.Equal("2025-10", result.Evidence!["deviceSecurityMonth"]!.GetValue<string>());
        Assert.Equal(("fail", "critical"), (result.Outcome.Result, result.Outcome.Severity));
        Assert.Equal(12, result.Evidence["monthsBehind"]!.GetValue<int>());
    }

    [Fact]
    public void A_pc_older_than_the_catalog_is_critical()
    {
        var result = Evaluate(1000, new(Windows10[^3..], "2026-10"));
        Assert.Equal(("fail", "critical"), (result.Outcome.Result, result.Outcome.Severity));
    }

    [Fact]
    public void A_catalog_without_the_expected_month_is_unknown()
    {
        var result = Evaluate(7725, new(Windows10[..^1], "2026-09"));
        Assert.Equal(("unknown", "release_catalog_stale"), (result.Outcome.Result, result.Outcome.ReasonCode));
    }

    [Fact]
    public void The_service_imports_a_month_from_the_day_after_its_patch_tuesday_and_three_months_back()
    {
        // Patch Tuesday of December 2026 is the 8th.
        Assert.Equal(["2026-09", "2026-10", "2026-11"], ReleaseCatalogCheckJob.ReleasedMonths(new DateTimeOffset(2026, 12, 8, 23, 0, 0, TimeSpan.Zero)));
        Assert.Equal(["2026-09", "2026-10", "2026-11", "2026-12"], ReleaseCatalogCheckJob.ReleasedMonths(new DateTimeOffset(2026, 12, 9, 1, 0, 0, TimeSpan.Zero)));
    }

    private static ServerOutcome Evaluate(int ubr, ReleaseCatalogView catalog)
    {
        using var inventory = JsonDocument.Parse($$"""{"editionId":"Professional","displayVersion":"22H2","build":19045,"ubr":{{ubr}},"architecture":"x64"}""");
        using var parameters = JsonDocument.Parse("""{"graceDays":14,"criticalBehindMonths":2}""");
        return ServerRules.PatchLevel(inventory.RootElement, catalog, parameters.RootElement, Now);
    }
}
