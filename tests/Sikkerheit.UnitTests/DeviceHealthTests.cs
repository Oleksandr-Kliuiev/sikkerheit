using System.Text.Json;
using Sikkerheit.Host.Assessment;
using static Sikkerheit.Host.Assessment.DeviceDiagnosticsReader;

namespace Sikkerheit.UnitTests;

public sealed class DeviceHealthTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 14, 0, 0, TimeSpan.Zero);
    private static readonly Guid Subject = Guid.NewGuid();
    private static JsonElement Json(object data) => JsonSerializer.SerializeToElement(data);
    private static RuleOutcome Rule(string check, object data, object? parameters = null) =>
        DeviceHealthRules.Evaluate(check, Json(data), Json(parameters ?? new { }), Now);

    [Theory]
    [InlineData("WIN-026")]
    [InlineData("MAC-011")]
    public void Unknown_disk_state_never_counts_as_recovery(string id)
    {
        Assert.Equal("critical", Rule(id, new { status = "failed" }).Severity);
        Assert.Equal("warning", Rule(id, new { status = "warning" }).Severity);
        Assert.Equal("pass", Rule(id, new { status = "healthy" }).Result);
        Assert.Equal("unknown", Rule(id, new { status = "unknown" }).Result);
    }

    [Theory]
    [InlineData("WIN-027")]
    [InlineData("MAC-012")]
    public void Missing_battery_is_distinct_from_unknown_capacity(string id)
    {
        string? Assess(bool present, int? capacityPercent) => Rule(id, new { present, capacityPercent }, new { minimumPercent = 70 }).Result;
        Assert.Equal("not_applicable", Assess(false, null));
        Assert.Equal("unknown", Assess(true, null));
        Assert.Equal("fail", Assess(true, 69));
        Assert.Equal("pass", Assess(true, 70));
    }

    [Theory]
    [InlineData("WIN-033")]
    [InlineData("MAC-013")]
    public void Backup_must_be_recent_with_no_later_failure(string id)
    {
        string? Assess(bool? configured, DateTimeOffset? lastSuccessAt, DateTimeOffset? lastFailureAt = null) =>
            Rule(id, new { configured, lastSuccessAt, lastFailureAt }, new { maxDays = 7 }).Result;
        Assert.Equal("unknown", Assess(null, null));
        Assert.Equal("not_applicable", Assess(false, null));
        Assert.Equal("unknown", Assess(true, null));
        Assert.Equal("fail", Assess(true, Now.AddDays(-8)));
        Assert.Equal("fail", Assess(true, Now.AddDays(-2), Now.AddHours(-1)));
        Assert.Equal("pass", Assess(true, Now.AddDays(-7), Now.AddDays(-8)));
        Assert.Equal("unknown", Assess(true, Now.AddHours(1)));
    }

    [Fact]
    public void Windows_thresholds_distinguish_absence_and_inconclusive_reads()
    {
        var days = new { maxDays = 30 };
        Assert.Equal("not_applicable", Rule("WIN-028", new { enabled = false }, days).Result);
        Assert.Equal("unknown", Rule("WIN-028", new { enabled = true, lastScanAt = (string?)null }, days).Result);
        Assert.Equal("fail", Rule("WIN-028", new { enabled = true, lastScanAt = Now.AddDays(-31) }, days).Result);
        Assert.Equal("pass", Rule("WIN-028", new { enabled = true, lastScanAt = Now.AddDays(-30) }, days).Result);
        Assert.Equal("unknown", Rule("WIN-029", new { lastAttemptAt = (string?)null, consecutiveFailures = 0 }, new { threshold = 3 }).Result);
        Assert.Equal("fail", Rule("WIN-029", new { lastAttemptAt = Now, consecutiveFailures = 3 }, new { threshold = 3 }).Result);
        Assert.Equal("pass", Rule("WIN-030", new { count = 2 }, new { threshold = 3 }).Result);
        Assert.Equal("fail", Rule("WIN-035", new { count = 10 }, new { threshold = 10 }).Result);
        Assert.Equal("fail", Rule("WIN-031", new { @checked = 3, stopped = new[] { "Schedule" } }).Result);
        Assert.Equal("unknown", Rule("WIN-031", new { @checked = 0, stopped = Array.Empty<string>() }).Result);
        Assert.Equal("not_applicable", Rule("WIN-032", new { @checked = 0 }).Result);
        Assert.Equal("fail", Rule("WIN-032", new { @checked = 1, earliestExpiry = Now.AddDays(14) }, new { warnDays = 14 }).Result);
        Assert.Equal("pass", Rule("WIN-034", new { offsetSeconds = 120 }, new { maxSeconds = 120 }).Result);
        Assert.Equal("fail", Rule("WIN-034", new { offsetSeconds = 121 }, new { maxSeconds = 120 }).Result);
    }

    [Fact]
    public void Apple_requires_fresh_metadata_and_confirmed_settings()
    {
        string? Updates(int age, int? availableUpdates) => Rule("MAC-015", new { lastCheckedAt = Now.AddDays(-age), availableUpdates },
            new { maxDays = 7 }).Result;
        Assert.Equal("pass", Updates(7, 0));
        Assert.Equal("unknown", Updates(8, 0));
        Assert.Equal("unknown", Updates(-1, 3));
        Assert.Equal("unknown", Updates(2, null));
        Assert.Equal("fail", Updates(3, 1));
        string? Settings(bool? automaticCheckEnabled, bool? criticalUpdateInstallEnabled) =>
            Rule("MAC-006", new { automaticCheckEnabled, criticalUpdateInstallEnabled }).Result;
        Assert.Equal("unknown", Settings(true, null));
        Assert.Equal("pass", Settings(true, true));
        Assert.Equal("fail", Settings(null, false));
    }

    [Fact]
    public void Mac_versions_are_numeric_and_partial_lists_cannot_confirm_recovery()
    {
        var policy = new { minimumVersions = new[] { new { bundleId = "Example.App", minimumVersion = "1.10" } } };
        string? Evaluate(string? version, bool complete) => Rule("MAC-014",
            new { complete, products = new[] { new { name = "Sample", bundleId = "example.app", version } } }, policy).Result;
        Assert.Equal("fail", Evaluate("1.9", false));
        Assert.Equal("pass", Evaluate("1.10.0", true));
        Assert.Equal("unknown", Evaluate("1.20", false));
        Assert.Equal("unknown", Evaluate(null, true));
        Assert.Equal("unknown", Evaluate("1.10-beta", true));
        Assert.Equal("not_applicable", Rule("MAC-014", new { }, new { minimumVersions = Array.Empty<object>() }).Result);
    }

    private static Sample Scan(int daysAgo, string key, object evidence, Guid? subject = null) =>
        new(Now.AddDays(-daysAgo), new Dictionary<string, Fact> { [key] = new(subject ?? Subject, Json(evidence)) });

    [Fact]
    public void Prediction_requires_consistent_volume_time_and_slope()
    {
        var checks = Json(new { });
        Sample Disk(int day, int free, int total = 1000) => Scan(day, "WIN-001", new { totalBytes = total, freeBytes = free });
        var samples = Enumerable.Range(0, 5).Select(day => Disk(day, 100 + day * 10)).ToArray();
        var trend = Build(samples, checks).Disk!;
        Assert.Equal(10, trend.EstimatedDays);
        Assert.Equal(-40, trend.ChangeBytes);
        Assert.Null(Build(samples, checks, stale: true).Disk!.EstimatedDays);
        Assert.Null(Build(samples[..3], checks).Disk!.EstimatedDays);
        Assert.Null(Build([Disk(0, 300), .. samples[1..]], checks).Disk!.EstimatedDays);
        Assert.Null(Build([Disk(0, 100, 2000), .. samples[1..]], checks).Disk!.ChangeBytes);
        Assert.Null(Build([Disk(0, 100), Disk(1, 100), Disk(2, 500), Disk(3, 120)], checks).Disk!.EstimatedDays);
    }

    [Fact]
    public void History_ignores_ambiguous_or_incomplete_programs_and_never_returns_account_ids()
    {
        Sample Apps(int day, bool complete, string version, Guid? subject = null) => Scan(day, "WIN-015",
            new { complete, products = new[] { new { name = "Sample", publisher = "Vendor", architecture = "x64", scope = "machine", version } } }, subject);
        var current = Apps(0, true, "2");
        var checks = Json(new { });
        Assert.Empty(Build([current, Apps(1, true, "1", Guid.NewGuid())], checks).Changes);
        Assert.Empty(Build([current, Apps(1, false, "1"), Apps(2, true, "1")], checks).Changes);
        var change = Assert.Single(Build([current, Apps(1, true, "1")], checks).Changes);
        Assert.Equal(new DeviceChange(Now, "version", "Sample", "1", "2"), change);
        Sample Admin(int day, string sid) => Scan(day, "WIN-008", new { members = new[] { new { sid } } });
        var changed = Build([Admin(0, "S-1-5-22"), Admin(1, "S-1-5-23")], checks);
        Assert.Equal(2, changed.TotalChanges);
        Assert.DoesNotContain("S-1-5-", JsonSerializer.Serialize(changed), StringComparison.Ordinal);
    }
}
