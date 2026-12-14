using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Agents;

/// <summary>One point per UTC day, so manual rescans do not carry extra weight. These are advisory signals only.</summary>
internal sealed record DailyVitals(DateTimeOffset At, string? Volume, long? Total, long? Free, int? Battery, int? Crashes, int? Shutdowns)
{
    internal static DailyVitals[] Append(DailyVitals[] days, DateTimeOffset at, List<ScanObservation> observations)
    {
        ScanObservation? Row(params string[] ids)
        {
            var matches = observations.Where(o => ids.Contains(o.CheckId)).Take(2).ToArray();
            return matches is [{ CollectionStatus: "collected", Evidence: not null } row] ? row : null;
        }
        static long? Number(ScanObservation? o, string field) =>
            o?.Evidence is { } e && e.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
        var disk = Row("WIN-001", "MAC-001", "LIN-001");
        var battery = Row("WIN-027", "MAC-012");
        var capacity = battery?.Evidence is { } b && b.GetProperty("present").GetBoolean() ? Number(battery, "capacityPercent") : null;
        var today = new DailyVitals(at, disk?.VolumeId, Number(disk, "totalBytes"), Number(disk, "freeBytes"),
            (int?)capacity, (int?)Number(Row("WIN-035"), "count"), (int?)Number(Row("WIN-030"), "count"));
        return days.Where(d => d.At >= at.AddDays(-14) && d.At.UtcDateTime.Date < at.UtcDateTime.Date).TakeLast(13).Append(today).ToArray();
    }

    internal static DeviceSignal[] Signals(DailyVitals[] days, DateTimeOffset now)
    {
        if (days.Length < 4 || days[^1].At > now.AddMinutes(5) || days[^1].At < now.AddHours(-24)) return [];
        var current = days[^1];
        var recent = days.Reverse().TakeWhile(d => d.At >= now.AddDays(-14)).ToList();
        var result = new List<DeviceSignal>();
        var disk = recent.TakeWhile(d => d.Volume == current.Volume && d.Total == current.Total && d.Free >= 0 && d.Free <= d.Total)
            .Select(d => (d.At, Free: d.Free!.Value)).ToList();
        if (DeviceDiagnosticsReader.EstimateDays(disk) is int forecast && forecast <= 30)
            result.Add(new("disk", disk[^1].At, disk[^1].Free, disk[0].Free, forecast));
        // The crash/shutdown values are overlapping seven-day windows. Compare levels, never sum them.
        void Deterioration(string kind, Func<DailyVitals, int?> select, int difference, bool falling)
        {
            var series = recent.TakeWhile(d => select(d) is not null).Reverse().ToList();
            if (series.Count < 4 || (current.At - series[0].At).TotalHours < 72) return;
            var values = series.Select(row => select(row)!.Value).ToArray();
            var sign = falling ? -1 : 1;
            if ((values[^1] - values[0]) * sign < difference ||
                (values[^2] - values[0]) * sign < difference / 2.0 ||
                values.Zip(values.Skip(1), (a, b) => (b - a) * sign).Count(change => change > 0) < 2) return;
            result.Add(new(kind, series[0].At, values[0], values[^1]));
        }
        Deterioration("battery", d => d.Battery, 5, true);
        Deterioration("crashes", d => d.Crashes, 3, false);
        Deterioration("shutdowns", d => d.Shutdowns, 2, false);
        return result.ToArray();
    }
}
