using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests;

public sealed class ExternalScheduleTimeTests
{
    [Fact]
    public void Downtime_coalesces_to_the_current_slot_without_replaying_historical_probes()
    {
        var first = DateTimeOffset.Parse("2026-10-01T12:00:00Z");
        Assert.Null(ExternalScheduleTime.Due("daily", first, first.AddTicks(-1)));
        var due = ExternalScheduleTime.Due("daily", first, first.AddDays(21).AddMinutes(5))!.Value;
        Assert.Equal((first.AddDays(21), first.AddDays(22), 21L, true), due);
        Assert.False(ExternalScheduleTime.Due("daily", first, first.AddMinutes(30))!.Value.InWindow);
        Assert.True(ExternalScheduleTime.Due("daily", first, first.AddMinutes(30).AddTicks(-1))!.Value.InWindow);
    }

    [Fact]
    public void Weekly_UTC_anchor_survives_DST_and_clock_rollback_without_shifting_or_repeating_a_slot()
    {
        var first = DateTimeOffset.Parse("2026-10-18T12:00:00Z");
        var slot = ExternalScheduleTime.Due("weekly", first, first.AddDays(7))!.Value;
        Assert.Equal(first.AddDays(7), slot.Due); Assert.Equal(first.AddDays(14), slot.Next);
        Assert.Null(ExternalScheduleTime.Due("weekly", slot.Next, first.AddDays(6)));
        Assert.Throws<ExternalValidationException>(() => ExternalScheduleTime.Due("hourly", first, first));
    }
}
