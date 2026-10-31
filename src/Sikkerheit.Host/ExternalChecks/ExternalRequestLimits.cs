using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Atomic sliding windows per web instance. Bounded state; scanner execution uses separate budgets.</summary>
public sealed class ExternalRequestLimits(TimeProvider clock)
{
    public const int StaffReadsPerMinute = 240;
    public const int StaffWritesPerMinute = 60;
    public const int OrganizationWritesPerMinute = 120;
    public const int InstanceRequestsPerMinute = 1200;
    public const int MaximumBuckets = 2048;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);
    private readonly object gate = new();
    private readonly Dictionary<string, Queue<long>> windows = new(StringComparer.Ordinal);

    public void Hit(Guid actor, Guid organization, bool write)
    {
        var now = clock.GetTimestamp();
        (string Key, int Limit)[] limits = write
            ? [("instance", InstanceRequestsPerMinute), ("write:" + actor, StaffWritesPerMinute),
                ("organization:" + organization, OrganizationWritesPerMinute)]
            : [("instance", InstanceRequestsPerMinute), ("read:" + actor, StaffReadsPerMinute)];
        lock (gate)
        {
            var missing = limits.Count(item => !windows.ContainsKey(item.Key));
            if (windows.Count + missing > MaximumBuckets)
            {
                foreach (var key in windows.Keys.ToArray())
                {
                    Trim(windows[key], now);
                    if (windows[key].Count == 0) windows.Remove(key);
                }
                if (windows.Count + limits.Count(item => !windows.ContainsKey(item.Key)) > MaximumBuckets)
                    throw Limited(60);
            }
            foreach (var (key, limit) in limits)
            {
                if (!windows.TryGetValue(key, out var queue)) windows[key] = queue = new();
                Trim(queue, now);
                if (queue.Count >= limit)
                    throw Limited(Math.Max(1, (int)Math.Ceiling((Window - clock.GetElapsedTime(queue.Peek(), now)).TotalSeconds)));
            }
            // No bucket is charged unless every partition accepts the request.
            foreach (var item in limits) windows[item.Key].Enqueue(now);
        }
    }

    private void Trim(Queue<long> queue, long now)
    {
        while (queue.Count > 0 && clock.GetElapsedTime(queue.Peek(), now) >= Window) queue.Dequeue();
    }

    private static ApiProblemException Limited(int retry) => new(ProblemCodes.RateLimited, retryAfterSeconds: retry);

    internal static async ValueTask<object?> Filter(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        if (http.User.Identity?.IsAuthenticated == true && Actor.From(http.User).HasAny(StaffRoles.All)
            && Guid.TryParse(http.Request.RouteValues["organizationId"]?.ToString(), out var org))
            http.RequestServices.GetRequiredService<ExternalRequestLimits>().Hit(Actor.From(http.User).EntraUserId, org,
                !HttpMethods.IsGet(http.Request.Method) && !HttpMethods.IsHead(http.Request.Method));
        return await next(context);
    }
}
