using System.Text.Json;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class DeviceCheckReviewTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-28T08:00:00Z");
    private static JsonElement Json(string text) => JsonSerializer.Deserialize<JsonElement>(text);
    private static DeviceReviewFact SoftwareFact(string version = "100.0", string quality = "fresh") => new(Now, "collected",
        Json($$"""{"complete":true,"products":[{"name":"Google Chrome","publisher":"Google LLC","architecture":"unknown","scope":"machine","version":"{{version}}"}]}"""), quality);
    private static BrowserVersionSnapshot Catalog(bool same = true) => new(Now, new[] { "x86", "x64", "arm64" }
        .Select(a => new BrowserVersionTarget("Google Chrome", "Google LLC", a, a == "arm64" && !same ? "101.0" : "100.0", "vendor")).ToArray());

    [Theory]
    [InlineData("99.9", "outdated")]
    [InlineData("100.0", "current")]
    [InlineData("101.0", "newer_than_catalog")]
    [InlineData("v100-beta", "unknown")]
    public void Version_results_use_the_shared_numeric_matcher(string installed, string expected) =>
        Assert.Equal(expected, Assert.Single(DeviceCheckReview.Software(SoftwareFact(installed), Catalog(), Now).Products).Status);

    [Fact]
    public void Unknown_architecture_needs_equal_targets_for_all_three_architectures()
    {
        Assert.Equal("current", Assert.Single(DeviceCheckReview.Software(SoftwareFact(), Catalog(), Now).Products).Status);
        Assert.Equal("unknown", Assert.Single(DeviceCheckReview.Software(SoftwareFact(), Catalog(false), Now).Products).Status);
        Assert.Equal("unknown", Assert.Single(DeviceCheckReview.Software(SoftwareFact(), Catalog() with { Targets = Catalog().Targets.Take(2).ToArray() }, Now).Products).Status);
    }

    [Fact]
    public void Stale_future_missing_or_failed_sources_do_not_report_up_to_date()
    {
        Assert.Empty(DeviceCheckReview.Software(SoftwareFact(quality: "stale_or_future"), Catalog(), Now).Products);
        Assert.Equal("unknown", DeviceCheckReview.Software(SoftwareFact(), Catalog() with { FetchedAt = Now.AddDays(-2) }, Now).Status);
        Assert.Equal("unknown", DeviceCheckReview.Software(SoftwareFact(), Catalog() with { FetchedAt = Now.AddHours(1) }, Now).Status);
        Assert.Equal("unavailable", DeviceCheckReview.Software(SoftwareFact() with { CollectionStatus = "error" }, Catalog(), Now).Status);
        Assert.Equal("unavailable", DeviceCheckReview.Software(null, Catalog(), Now).Status);
    }

    private static AteraInventoryDevice External(AteraPatch[]? available, DateTimeOffset? at = null) =>
        new(Guid.NewGuid(), 894, 20, Guid.NewGuid(), "imported", null, Now, "Lab", "macOS", true, Now,
            new(at ?? Now, available, Now, 5, "hash"));

    [Fact]
    public void Alternative_os_versions_are_one_choice_group_and_not_vulnerabilities()
    {
        var rows = new[] { new AteraPatch("macOS Tahoe (26.7)", "Upgrades", null, null),
            new AteraPatch("macOS Tahoe (26.7.1)", "Upgrades", null, null), new AteraPatch("Safari (27.2)", "Recommended", null, null) };
        var result = DeviceCheckReview.Patches("macos", External(rows), null, Now);
        Assert.Equal(3, result.RawCount);
        Assert.Equal(2, Assert.Single(result.Groups, g => g.Kind == "os_choices").Count);
        Assert.Null(result.RebootRequired);
    }

    [Fact]
    public void Missing_stale_or_partial_patch_lists_are_not_an_empty_clean_list()
    {
        Assert.Equal("unknown", DeviceCheckReview.Patches("windows", External(null), null, Now).Status);
        Assert.Equal("none_reported", DeviceCheckReview.Patches("windows", External([]), null, Now).Status);
        Assert.Equal("unknown", DeviceCheckReview.Patches("windows", External([], Now.AddDays(-2)), null, Now).Status);
        Assert.Equal("unknown", DeviceCheckReview.Patches("windows", External([], Now.AddHours(1)), null, Now).Status);
        Assert.Equal("unknown", DeviceCheckReview.Patches("windows", External([]) with { Status = "partial" }, null, Now).Status);
    }

    [Fact]
    public void Reboot_comes_from_a_fresh_native_fact_not_the_external_patch_count()
    {
        var reboot = new DeviceReviewFact(Now, "collected", Json("""{"rebootRequired":true}"""), "fresh");
        Assert.True(DeviceCheckReview.Patches("windows", External([]), reboot, Now).RebootRequired);
        Assert.Null(DeviceCheckReview.Patches("windows", External([]), reboot with { Quality = "stale_or_future" }, Now).RebootRequired);
    }

    [Fact]
    public void Xprotect_bundle_and_history_never_become_receipts_or_active_protection()
    {
        var fact = new DeviceReviewFact(Now, "collected", Json("""{"configurationVersion":null,"payloadVersion":null,"configurationBundleVersion":"5368","payloadBundleVersion":"170","automaticSecurityUpdatesEnabled":true}"""), "fresh");
        var result = DeviceCheckReview.XProtect(fact, External([]), Now);
        Assert.Equal("bundles_without_receipts", result.Status);
        Assert.Equal("5368", result.ConfigurationBundleVersion);
        Assert.Null(result.ConfigurationReceiptVersion);
        Assert.False(result.CurrentProtectionConfirmed);
        var old = DeviceCheckReview.XProtect(fact with { Evidence = Json("""{"configurationVersion":null,"payloadVersion":null}""") }, null, Now);
        Assert.Equal("receipts_unavailable", old.Status);
        Assert.False(old.CurrentProtectionConfirmed);
    }
}
