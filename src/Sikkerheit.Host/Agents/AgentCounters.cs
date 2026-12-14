using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Agents;

/// <summary>Absolute counters live on the device. Compare under the device row lock before committing the next sample.</summary>
public sealed record AgentCounters(long Starts, long Dropped, long Rejected, long Abandoned, bool NewCrash)
{
    private const string History = "counterHours";
    private static long Hour(DateTimeOffset at) => at.ToUnixTimeSeconds() / 3600;

    public static (string Json, AgentCounters Delta) Observe(string previous, JsonElement checkIn, DateTimeOffset now)
    {
        using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(previous) ? "{}" : previous);
        var old = document.RootElement;
        long Increase(string key)
        {
            if (!old.TryGetProperty(key, out var before) || !before.TryGetInt64(out var last)) return 0;
            var value = JsonNumbers.Int64(checkIn.GetProperty(key));
            return value >= last ? value - last : 0;
        }
        var delta = new AgentCounters(Increase("serviceStarts"), Increase("droppedBatchCount"),
            Increase("rejectedBatchCount"), Increase("abandonedCollectors"),
            checkIn.TryGetProperty("lastCrashAt", out var crash) && (!old.TryGetProperty("lastCrashAt", out var lastCrash)
                || !JsonElement.DeepEquals(crash, lastCrash)));
        var stored = JsonNode.Parse(Devices.Telemetry(checkIn)!)!.AsObject();
        var hours = new JsonArray();
        var hour = Hour(now);
        var starts = delta.Starts;
        var dropped = delta.Dropped;
        var rejected = delta.Rejected;
        var abandoned = delta.Abandoned;
        if (old.TryGetProperty(History, out var history))
        {
            foreach (var row in history.EnumerateArray())
            {
                var at = row[0].GetInt64();
                if (at == hour)
                {
                    starts += row[1].GetInt64();
                    dropped += row[2].GetInt64();
                    rejected += row[3].GetInt64();
                    if (row.GetArrayLength() > 4) abandoned += row[4].GetInt64();
                }
                else if (at > hour - 24 && at < hour) hours.Add(JsonNode.Parse(row.GetRawText()));
            }
        }
        if (starts > 0 || dropped > 0 || rejected > 0 || abandoned > 0) hours.Add(new JsonArray(hour, starts, dropped, rejected, abandoned));
        if (hours.Count > 0) stored[History] = hours;
        return (stored.ToJsonString(), delta);
    }

    public static AgentCounters Recent(string telemetry, DateTimeOffset now)
    {
        using var document = JsonDocument.Parse(telemetry);
        long starts = 0, dropped = 0, rejected = 0, abandoned = 0;
        if (document.RootElement.TryGetProperty(History, out var history))
        {
            foreach (var row in history.EnumerateArray())
            {
                var age = Hour(now) - row[0].GetInt64();
                if (age is < 0 or >= 24) continue;
                starts += row[1].GetInt64();
                dropped += row[2].GetInt64();
                rejected += row[3].GetInt64();
                if (row.GetArrayLength() > 4) abandoned += row[4].GetInt64();
            }
        }
        return new AgentCounters(starts, dropped, rejected, abandoned, false);
    }
}
