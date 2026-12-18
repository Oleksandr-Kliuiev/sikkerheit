using System.Text.Json;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Windows;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

public sealed class DeviceHealthCollectorTests
{
    [Theory]
    [InlineData(40, 50, 80)]
    [InlineData(101, 100, 100)]
    [InlineData(200, 100, null)]
    [InlineData(30, 0, null)]
    [InlineData(-1, 50, null)]
    public void Battery_readings_must_be_plausible(int full, int design, int? expected) =>
        Assert.Equal(expected, DeviceHealth.Capacity(full, design));

    [Fact]
    public void Event_counts_stop_at_success_and_do_not_expose_paths()
    {
        var at = AgentFixture.Start;
        var attempts = WindowsEventFacts.Aggregate("WIN-029", [new(20, at), new(20, at), new(19, at), new(20, at)]);
        Assert.Equal(2, attempts["consecutiveFailures"]!.GetValue<int>());
        var backup = WindowsEventFacts.Aggregate("WIN-033", [new(517, at), new(4, at.AddHours(-1))]);
        Assert.NotNull(backup["lastFailureAt"]);
        Assert.NotNull(backup["lastSuccessAt"]);
        Assert.Null(WindowsEventFacts.Aggregate("WIN-033", [])["configured"]);
        Assert.Null(WindowsEventFacts.ProgramName(@"C:\Users\Example\App.exe"));
        Assert.Null(WindowsEventFacts.ProgramName("App.exe --private"));
        Assert.Equal("App.exe", WindowsEventFacts.ProgramName("App.exe"));
        var crash = WindowsEventFacts.Aggregate("WIN-035", [new(1000, at, "App.exe"), new(1000, at, "app.exe"), new(1000, at)]);
        Assert.Equal(3, crash["count"]!.GetValue<int>());
        Assert.Equal(2, crash["topCount"]!.GetValue<int>());
        Assert.Null(DeviceHealth.Label("serial/path", 100));
        Assert.Null(DeviceHealth.Label("bad\u202evalue", 100));
    }

    [Fact]
    public void Updates_count_only_the_same_number_since_the_last_success()
    {
        var at = DateTimeOffset.UtcNow;
        Assert.Equal("KB1234567", WindowsEventFacts.UpdateNumber("Update title (kb1234567)"));
        Assert.Null(WindowsEventFacts.UpdateNumber("KB1234567 and KB2345678"));
        Assert.Null(WindowsEventFacts.UpdateNumber("personalKB1234567"));
        var facts = WindowsEventFacts.Aggregate("WIN-029",
            [new(20, at, Update: "KB1234567"), new(20, at, Update: "KB2345678"), new(20, at, Update: "KB1234567"),
             new(19, at), new(20, at, Update: "KB1234567")]);
        Assert.Equal(3, facts["consecutiveFailures"]!.GetValue<int>());
        Assert.Equal("KB1234567", facts["lastFailedUpdate"]!.GetValue<string>());
        Assert.Equal(2, facts["sameUpdateFailures"]!.GetValue<int>());
    }

    [Fact]
    public void Each_destination_counts_only_its_latest_snapshot_and_empty_targets_are_visible()
    {
        var data = MacHealth.Backups(Plist("""
            <key>Destinations</key><array><dict><key>SnapshotDates</key><array>
            <date>2026-10-01T00:00:00Z</date><date>2026-12-11T00:00:00Z</date></array></dict>
            <dict><key>SnapshotDates</key><array><date>2026-12-07T00:00:00Z</date></array></dict>
            <dict><key>SnapshotDates</key><array/></dict></array>
            """)).Evidence!;
        Assert.Equal(3, data["destinations"]!.GetValue<int>());
        Assert.Equal(1, data["withoutSnapshot"]!.GetValue<int>());
        Assert.StartsWith("2026-12-07", data["oldestSuccessAt"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.StartsWith("2026-12-11", data["lastSuccessAt"]!.GetValue<string>(), StringComparison.Ordinal);
    }

    private static MacCommandResult Plist(string content) => new(0, "<plist><dict>" + content + "</dict></plist>");

    [Fact]
    public void Mac_health_uses_only_confirmed_local_facts()
    {
        var healthy = MacHealth.Storage(Plist("<key>SMARTStatus</key><string>Verified</string>"));
        Assert.Equal("healthy", healthy.Evidence!["status"]!.GetValue<string>());
        var multi = MacHealth.Storage(Plist("<key>SMARTStatus</key><string>Verified</string><key>APFSPhysicalStores</key><array><dict/><dict/></array>"));
        Assert.Equal("unknown", multi.Evidence!["status"]!.GetValue<string>());
        var battery = MacHealth.Battery(new(0, """
            {"SPPowerDataType":[{"sppower_battery_health_info":{"sppower_battery_health_maximum_capacity":"78\u00a0%"}}]}
            """));
        Assert.Equal(78, battery.Evidence!["capacityPercent"]!.GetValue<int>());
        var unknown = MacHealth.Battery(new(0, """{"SPPowerDataType":[{"_name":"spbattery_information"}]}"""));
        Assert.True(unknown.Evidence!["present"]!.GetValue<bool>());
        Assert.Null(unknown.Evidence["capacityPercent"]);
        var copies = MacHealth.Backups(Plist("""
            <key>Destinations</key><array><dict><key>Private</key><string>do not export</string>
            <key>SnapshotDates</key><array><date>2026-12-11T08:00:00Z</date><date>2026-12-10T08:00:00Z</date></array></dict></array>
            """));
        Assert.StartsWith("2026-12-11", copies.Evidence!["lastSuccessAt"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.DoesNotContain("Private", copies.Evidence.ToJsonString(), StringComparison.Ordinal);
        Assert.Null(MacHealth.Updates(Plist("")).Evidence!["availableUpdates"]);
        Assert.Equal("permission_denied", Assert.Throws<CollectorException>(() => MacHealth.Backups(new(1, ""))).ReasonCode);
    }

    [Fact]
    public void Denied_Time_Machine_preferences_fall_back_to_tmutil_only_when_no_destination_exists()
    {
        var denied = new MacCommandResult(1, "");
        const string empty = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict></dict></plist>
            """;
        var none = MacHealth.Backups(denied, () => new(0, empty));
        Assert.True(none.IsCollected);
        Assert.False(none.Evidence!["configured"]!.GetValue<bool>());
        Assert.Equal(0, none.Evidence["destinations"]!.GetValue<int>());
        Assert.Null(none.Evidence["lastSuccessAt"]);
        Assert.True(MacHealth.Backups(denied, () => Plist("<key>Destinations</key><array></array>")).IsCollected);

        // A configured destination has unreadable snapshot dates: the denial stays visible.
        var configured = Plist("<key>Destinations</key><array><dict><key>Name</key><string>Disk</string></dict></array>");
        Assert.Equal("permission_denied", Assert.Throws<CollectorException>(() => MacHealth.Backups(denied, () => configured)).ReasonCode);
        Assert.Equal("permission_denied", Assert.Throws<CollectorException>(() => MacHealth.Backups(denied, () => new(1, ""))).ReasonCode);
        Assert.Equal("permission_denied", Assert.Throws<CollectorException>(() => MacHealth.Backups(denied, () => new(0, "not xml"))).ReasonCode);
        Assert.Equal("permission_denied", Assert.Throws<CollectorException>(
            () => MacHealth.Backups(denied, () => Plist("<key>Other</key><string>x</string>"))).ReasonCode);

        // Readable preferences are used as before; tmutil is not asked.
        var asked = false;
        var readable = MacHealth.Backups(Plist("<key>Destinations</key><array></array>"), () => { asked = true; return new(0, empty); });
        Assert.False(asked);
        Assert.False(readable.Evidence!["configured"]!.GetValue<bool>());
    }

    [Fact(Explicit = true)]
    public async Task Native_Mac_health_contract_smoke_without_upload_or_raw_data_in_the_log()
    {
        Assert.True(OperatingSystem.IsMacOS());
        var ct = TestContext.Current.CancellationToken;
        var collectors = MacCollectors.Create(new MacCommands()).Skip(10).ToList();
        var items = await new CollectorRunner().RunAsync(collectors, new(DateTimeOffset.UtcNow, FakeVolume.Os, ct), CollectorLimits.Default);
        var schemas = new ContractSchemas();
        Assert.Equal(6, items.Count);
        foreach (var item in items)
        {
            var id = item.Collector.CheckId;
            if (id == "MAC-013" && !item.Outcome.IsCollected)
            {
                Assert.Contains(item.Outcome.ReasonCode, new[] { "permission_denied", "unsupported" });
                continue;
            }
            Assert.True(item.Outcome.IsCollected, id + " " + item.Outcome.ReasonCode);
            var observation = JsonSerializer.SerializeToElement(new
            {
                checkId = id, collectorVersion = item.Collector.CollectorVersion, subject = new { type = "device" },
                observedAt = "2026-12-12T08:00:00Z", collectionStatus = "collected", evidence = item.Outcome.Evidence,
            });
            Assert.True(schemas.ValidateStandalone("observation.schema.json", observation).Count == 0, id);
        }
    }
}
