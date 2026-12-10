using System.Collections.Concurrent;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Installation;

/// <summary>
/// Wrong short codes (/k/XXXX-XXXX) are limited much harder than the anonymous limits: 30 an hour from one address and
/// 300 an hour for the whole service. Over either budget every short code answers 429 for the rest of the hour, also a
/// right one; the long link from the e-mail keeps working. With 31^8 codes that makes guessing a live code impractical.
/// </summary>
public sealed class InstallCodeLimits(TimeProvider clock)
{
    public const int MissesPerAddressPerHour = 30;
    public const int MissesPerServicePerHour = 300;
    private static readonly TimeSpan Window = TimeSpan.FromHours(1);
    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _misses = new(StringComparer.Ordinal);

    private static string Address(HttpContext http) => "ip:" + (http.Connection.RemoteIpAddress?.ToString() ?? "unknown");

    /// <summary>429 when the address or the service has used its budget of wrong codes for the hour.</summary>
    public void Check(HttpContext http)
    {
        var now = clock.GetUtcNow();
        if (Count(Address(http), now) >= MissesPerAddressPerHour || Count("service", now) >= MissesPerServicePerHour)
            throw new ApiProblemException(ProblemCodes.RateLimited, retryAfterSeconds: 3600);
    }

    public void Miss(HttpContext http)
    {
        var now = clock.GetUtcNow();
        foreach (var bucket in new[] { Address(http), "service" })
        {
            var queue = _misses.GetOrAdd(bucket, _ => new Queue<DateTimeOffset>());
            lock (queue) queue.Enqueue(now);
        }
        if (_misses.Count > 20_000)
            foreach (var (key, queue) in _misses)
                lock (queue) if (queue.Count == 0 || queue.Peek() <= now - Window) _misses.TryRemove(key, out _);
    }

    private int Count(string bucket, DateTimeOffset now)
    {
        if (!_misses.TryGetValue(bucket, out var queue)) return 0;
        lock (queue)
        {
            while (queue.Count > 0 && queue.Peek() <= now - Window) queue.Dequeue();
            return queue.Count;
        }
    }
}
