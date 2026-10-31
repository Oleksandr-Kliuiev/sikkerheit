using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalRequestLimitsTests
{
    private sealed class Clock : TimeProvider
    {
        private long timestamp;
        public DateTimeOffset Utc { get; set; } = DateTimeOffset.Parse("2026-10-29T12:00:00Z");
        public override DateTimeOffset GetUtcNow() => Utc;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref timestamp);
        public void Advance(TimeSpan value) => Interlocked.Add(ref timestamp, value.Ticks);
    }

    [Fact]
    public void Staff_windows_are_shared_across_organizations_but_separate_for_read_and_write()
    {
        var clock = new Clock(); var limits = new ExternalRequestLimits(clock); var actor = Guid.NewGuid();
        for (var i = 0; i < ExternalRequestLimits.StaffReadsPerMinute; i++) limits.Hit(actor, Guid.NewGuid(), false);
        Assert.Equal("rate_limited", Assert.Throws<ApiProblemException>(() => limits.Hit(actor, Guid.NewGuid(), false)).Code);
        limits.Hit(actor, Guid.NewGuid(), true);
        limits.Hit(Guid.NewGuid(), Guid.NewGuid(), false);
        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Equal(1, Assert.Throws<ApiProblemException>(() => limits.Hit(actor, Guid.NewGuid(), false)).RetryAfterSeconds);
        clock.Advance(TimeSpan.FromSeconds(1));
        limits.Hit(actor, Guid.NewGuid(), false);
    }

    [Fact]
    public void Organization_and_instance_windows_are_atomic_and_independent_of_wall_clock_changes()
    {
        var clock = new Clock(); var limits = new ExternalRequestLimits(clock); var org = Guid.NewGuid();
        for (var i = 0; i < ExternalRequestLimits.OrganizationWritesPerMinute; i++) limits.Hit(Guid.NewGuid(), org, true);
        var rejected = Guid.NewGuid();
        for (var i = 0; i < 150; i++) Assert.Throws<ApiProblemException>(() => limits.Hit(rejected, org, true));
        for (var i = 0; i < ExternalRequestLimits.StaffWritesPerMinute; i++) limits.Hit(rejected, Guid.NewGuid(), true);
        Assert.Throws<ApiProblemException>(() => limits.Hit(rejected, Guid.NewGuid(), true));
        // UTC jumps cannot extend or reset a monotonic window.
        clock.Utc = clock.Utc.AddDays(30);
        Assert.Equal(60, Assert.Throws<ApiProblemException>(() => limits.Hit(rejected, Guid.NewGuid(), true)).RetryAfterSeconds);
        clock.Utc = clock.Utc.AddDays(-60); clock.Advance(TimeSpan.FromMinutes(1));
        limits.Hit(rejected, org, true);
    }

    [Fact]
    public void Global_limit_prevents_actor_rotation_and_concurrent_calls_cannot_overshoot()
    {
        var limits = new ExternalRequestLimits(new Clock()); var successes = 0;
        Parallel.For(0, ExternalRequestLimits.InstanceRequestsPerMinute + 100, _ =>
        {
            try { limits.Hit(Guid.NewGuid(), Guid.NewGuid(), false); Interlocked.Increment(ref successes); }
            catch (ApiProblemException error) { Assert.Equal("rate_limited", error.Code); }
        });
        Assert.Equal(ExternalRequestLimits.InstanceRequestsPerMinute, successes);
    }

    [Fact]
    public void Cache_capacity_is_bounded_without_evicting_live_rate_buckets()
    {
        var clock = new Clock(); var limits = new ExternalRequestLimits(clock);
        for (var i = 0; i < (ExternalRequestLimits.MaximumBuckets - 1) / 2; i++)
            limits.Hit(Guid.NewGuid(), Guid.NewGuid(), true);
        Assert.Throws<ApiProblemException>(() => limits.Hit(Guid.NewGuid(), Guid.NewGuid(), true));
        clock.Advance(TimeSpan.FromMinutes(1));
        limits.Hit(Guid.NewGuid(), Guid.NewGuid(), true);
    }
}
