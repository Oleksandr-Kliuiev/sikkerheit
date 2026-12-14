using System.Text.Json;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using static Sikkerheit.Host.Assessment.DeviceDiagnosticsReader;

namespace Sikkerheit.UnitTests;

public sealed class DeviceCareTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
    private static JsonElement Json(object obj) => JsonSerializer.SerializeToElement(obj);

    private static void Contact(Device device, DateTimeOffset at, int cpu = 0, int starts = 1, int memory = 32,
        int policy = 4, bool rejected = false, bool legacy = false)
    {
        var metrics = new { serviceStarts = starts, workingSetMb = memory, cpuSeconds = cpu, configRejected = rejected };
        AgentJournal.CheckIn(device, JsonSerializer.Serialize(metrics), at,
            Json(new { policyVersion = policy, activeCheckIds = new[] { "WIN-001" } }),
            JsonSerializer.Serialize(new { activeCheckIds = legacy ? new[] { "WIN-001", "WIN-025" } : ["WIN-001"] }));
    }

    private static ScanObservation Observation(DateTimeOffset at, long free = 100) =>
        new("WIN-001", "volume", "C", null, at, "collected", Json(new { freeBytes = free, totalBytes = 200 }), null);

    [Fact]
    public void A_version_requires_its_own_full_scan_and_confirmation_expires_on_configuration_change()
    {
        var d = new Device { AgentVersion = "0.3.12" };
        Assert.Null(AgentJournal.Describe(d, Now));
        Contact(d, Now, legacy: true);
        AgentJournal.Scan(d, "0.3.12", 4, Now, false, [Observation(Now)]);
        var old = AgentJournal.Describe(d, Now)!;
        Assert.Equal(Now, old.SupportedScanAt);
        Assert.Null(old.VerifiedAt);
        Assert.Equal("WIN-025", Assert.Single(old.MissingChecks));
        d.AgentVersion = "0.3.15";
        var next = Now.AddHours(1);
        Contact(d, next);
        AgentJournal.Scan(d, "0.3.12", 4, next, true, [Observation(next)]);
        AgentJournal.Scan(d, "0.3.15", 4, Now, true, [Observation(Now)]);
        AgentJournal.Scan(d, "0.3.15", 3, next, true, [Observation(next)]);
        Assert.Null(AgentJournal.Describe(d, next)!.VerifiedAt);
        AgentJournal.Scan(d, "0.3.15", 4, next, true, [Observation(next)]);
        Contact(d, next.AddMinutes(1));
        var current = AgentJournal.Describe(d, next.AddMinutes(1))!;
        Assert.Equal("0.3.12", current.PreviousVersion);
        Assert.Equal(next, current.VerifiedAt);
        d.ClockStatus = "inconsistent";
        Assert.Null(AgentJournal.Describe(d, next)!.VerifiedAt);
        d.ClockStatus = "ok";
        Contact(d, next.AddMinutes(2), policy: 5);
        Assert.Null(AgentJournal.Describe(d, next)!.VerifiedAt);
        Contact(d, next.AddMinutes(3), policy: 5, rejected: true);
        AgentJournal.Scan(d, "0.3.15", 5, next, true, [Observation(next) with { ReasonCode = "collector_timeout" }]);
        Assert.Null(AgentJournal.Describe(d, next)!.VerifiedAt);
        Assert.Equal("WIN-001", Assert.Single(AgentJournal.Describe(d, next)!.Timeouts));
    }

    [Fact]
    public void The_first_contact_after_server_upgrade_keeps_the_last_reported_version()
    {
        var d = new Device { AgentVersion = "0.3.15" };
        var configuration = Json(new { policyVersion = 3, activeCheckIds = new[] { "WIN-001" } });
        var metrics = Json(new { configRejected = false }).GetRawText();
        AgentJournal.CheckIn(d, metrics, Now, configuration, configuration.GetRawText(), "0.3.14");
        var pulse = AgentJournal.Describe(d, Now)!;
        Assert.Equal("0.3.14", pulse.PreviousVersion);
        Assert.Null(pulse.VerifiedAt);
        Assert.Null(pulse.CpuPercent);
    }

    [Fact]
    public void Resource_alerts_require_repeated_measurements_and_cpu_never_spans_a_restart()
    {
        var d = new Device { AgentVersion = "0.3.15" };
        Contact(d, Now);
        Contact(d, Now.AddMinutes(1), 30, memory: 600);
        Assert.Null(AgentJournal.Describe(d, Now.AddMinutes(1))!.ResourceAlert);
        Contact(d, Now.AddMinutes(2), 60, memory: 600);
        var high = AgentJournal.Describe(d, Now.AddMinutes(2))!;
        Assert.Equal(50, high.CpuPercent);
        Assert.Equal("both", high.ResourceAlert);
        Contact(d, Now.AddMinutes(3), 90, starts: 2);
        var restarted = AgentJournal.Describe(d, Now.AddMinutes(3))!;
        Assert.Null(restarted.CpuPercent);
        Assert.Null(restarted.ResourceAlert);
    }

    [Fact]
    public void Trends_require_several_days_and_a_stable_volume_and_expire_without_new_readings()
    {
        DailyVitals[] history = [];
        for (var i = 0; i < 4; i++)
        {
            var at = Now.AddDays(i - 3);
            history = DailyVitals.Append(history, at.AddMinutes(-1), [Observation(at)]);
            history = DailyVitals.Append(history, at, [Observation(at, 100 - 10 * i)]);
            history[^1] = history[^1] with { Battery = 90 - i * 2, Crashes = i, Shutdowns = i };
        }
        Assert.Equal(4, history.Length);
        Assert.Empty(DailyVitals.Signals(history[..3], Now));
        var signals = DailyVitals.Signals(history, Now);
        Assert.Equal(7, Assert.Single(signals, s => s.Kind == "disk").Days);
        Assert.Equal(4, signals.Length);
        Assert.Empty(DailyVitals.Signals(history, Now.AddDays(2)));
        history[1] = history[1] with { Volume = "D", Battery = null };
        Assert.DoesNotContain(DailyVitals.Signals(history, Now), s => s.Kind is "disk" or "battery");
    }

    [Fact]
    public void Correlation_requires_one_matching_update_and_an_increase_for_the_same_application()
    {
        var subject = Guid.NewGuid();
        Sample Scan(DateTimeOffset at, string version, int count, bool complete = true) => new(at, new Dictionary<string, Fact>
        {
            ["WIN-015"] = new(subject, Json(new { complete, products = new[] { new { name = "Test Editor", version } } })),
            ["WIN-035"] = new(subject, Json(new { count, topApplication = "editor.exe", topCount = count })),
        });
        var a = Scan(Now, "1", 1);
        CrashCorrelation? Match(Sample b)
        {
            var changes = new List<DeviceChange>();
            DeviceChanges.Compare(a, b, changes);
            return DeviceChanges.Correlate(a, b, changes);
        }
        Assert.NotNull(Match(Scan(Now.AddHours(1), "2", 4)));
        Assert.Null(Match(Scan(Now.AddHours(1), "2", 1)));
        Assert.Null(Match(Scan(Now.AddHours(1), "2", 4, false)));
        Assert.Null(Match(Scan(Now.AddHours(25), "2", 4)));
    }

    [Fact]
    public void An_unused_certificate_does_not_raise_a_service_alarm_and_a_good_copy_cannot_mask_a_bad_target()
    {
        RuleOutcome Cert(int boundCount, DateTimeOffset? boundExpiry) => DeviceHealthRules.Evaluate("WIN-032",
            Json(new { @checked = 2, earliestExpiry = Now, boundCount, boundExpiry }), Json(new { warnDays = 14 }), Now);
        Assert.Equal("unknown", Cert(0, null).Result);
        Assert.Equal("health.boundExpiry", Cert(1, Now.AddDays(1)).Explanation);
        Assert.Equal("unknown", Cert(1, Now.AddDays(90)).Result);
        Assert.Equal("unknown", Cert(3, Now).Result);
        RuleOutcome Backup(int withoutSnapshot, DateTimeOffset oldestSuccessAt) => DeviceHealthRules.Evaluate("MAC-013",
            Json(new { configured = true, destinations = 2, lastSuccessAt = Now, oldestSuccessAt, withoutSnapshot }),
            Json(new { maxDays = 7 }), Now);
        Assert.Equal("pass", Backup(0, Now).Result);
        Assert.Equal("health.oldDestination", Backup(0, Now.AddDays(-10)).Explanation);
        Assert.Equal("health.missingDestination", Backup(1, Now).Explanation);
        var update = DeviceHealthRules.Evaluate("WIN-029",
            Json(new { consecutiveFailures = 4, sameUpdateFailures = 2, lastFailedUpdate = "KB1234567", lastAttemptAt = Now }),
            Json(new { threshold = 3 }), Now);
        Assert.Equal("2", update.Arguments!["retries"]);
    }
}
