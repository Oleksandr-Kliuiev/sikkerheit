namespace Sikkerheit.Host.ExternalChecks;

/// <summary>UTC daily/weekly slots, one current slot at most. No replay of missed historical probes.</summary>
public static class ExternalScheduleTime
{
    public static readonly TimeSpan MaximumLateness = TimeSpan.FromMinutes(30);

    public static TimeSpan Interval(string cadence) => cadence switch
    {
        "daily" => TimeSpan.FromDays(1), "weekly" => TimeSpan.FromDays(7),
        _ => throw new ExternalValidationException("invalid_schedule"),
    };

    public static (DateTimeOffset Due, DateTimeOffset Next, long Skipped, bool InWindow)? Due(
        string cadence, DateTimeOffset next, DateTimeOffset now)
    {
        var interval = Interval(cadence);
        if (now < next) return null;
        var skipped = (now - next).Ticks / interval.Ticks;
        var due = next.AddTicks(skipped * interval.Ticks);
        return (due, due + interval, skipped, now - due < MaximumLateness);
    }
}
