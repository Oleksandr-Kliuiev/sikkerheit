using System.Net;
using System.Security.Cryptography;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Tests;

namespace Sikkerheit.MacNetworkLab;

internal static class EngineCases
{
    internal static async Task Run(AgentSession agent, LoopbackServer server, LoopbackProxy proxy, FakeServer backend,
        Func<string, Func<Task<object?>>, Task> run, Action<bool, string> check)
    {
        const string scans = "/api/v1/agent/scans";
        async Task Drain()
        {
            agent.Time.Advance(TimeSpan.FromHours(2));
            await agent.Step(10);
            check(agent.Buffer.Count == 0 && agent.Engine.State == AgentState.Active, "Recovery did not drain the backlog");
        }
        await run("offline_native_collection_restart_and_fifo_reconnect", async () =>
        {
            check(agent.Engine.State == AgentState.Active, "Initial enrollment did not succeed");
            var device = agent.Engine.DeviceId;
            var installation = File.ReadAllText(agent.Paths.InstallationIdFile);
            server.Offline = true;
            for (var day = 0; day < 4; day++) { agent.Time.Advance(TimeSpan.FromHours(25)); await agent.Step(3); }
            var queued = agent.Buffer.All().ToArray();
            check(queued.Length >= 3, "Agent stopped collecting while offline");
            var hashes = queued.Select(b => Convert.ToHexString(SHA256.HashData(b.Body))).ToArray();
            agent.Restart();
            check(agent.Engine.DeviceId == device && File.ReadAllText(agent.Paths.InstallationIdFile) == installation,
                "Identity changed after engine restart");
            check(hashes.SequenceEqual(agent.Buffer.All().Select(b => Convert.ToHexString(SHA256.HashData(b.Body)))),
                "SQLite backlog bytes changed on restart");
            server.Offline = false;
            await Drain();
            var accepted = backend.Accepted.Select(b => b["sequence"]!.GetValue<long>()).ToArray();
            check(accepted.SequenceEqual(accepted.Order()) && accepted.Distinct().Count() == accepted.Length, "FIFO order or uniqueness violated");
            check(queued.All(q => backend.Accepted.Any(b => b["scanId"]!.GetValue<string>() == q.ScanId)), "Queued scan lost during recovery");
            return new { offlineHoursSimulated = 100, queued = queued.Length, fifoVerified = true, sqliteBytesPreserved = true };
        });
        await run("offline_retention_bound_and_overflow_telemetry", async () =>
        {
            server.Offline = true;
            for (var day = 0; day < 10; day++) { agent.Time.Advance(TimeSpan.FromHours(25)); await agent.Step(3); }
            check(agent.Buffer.Count <= 7 && agent.Buffer.DroppedBatchCount >= 2, "Offline buffer retention is unbounded");
            var retained = agent.Buffer.Count;
            var dropped = agent.Buffer.DroppedBatchCount;
            server.Offline = false;
            await Drain();
            return new { offlineHoursSimulated = 250, retained, dropped, recovered = true };
        });
        await run("lost_scan_response_exact_bytes_duplicate_and_fifo", async () =>
        {
            var before = backend.Accepted.Count;
            server.LoseAfterProcessingPath = scans;
            agent.Time.Advance(TimeSpan.FromHours(25));
            await agent.Step(2);
            check(backend.Accepted.Count == before + 1 && agent.Buffer.Count == 1, "Lost response did not retain the accepted batch locally");
            var batch = agent.Buffer.Oldest()!;
            agent.Time.Advance(TimeSpan.FromMinutes(10));
            await agent.Step(4);
            var attempts = backend.Requests.Where(r => r.Path == scans && r.Json["scanId"]!.GetValue<string>() == batch.ScanId).ToArray();
            check(attempts.Length >= 2 && attempts.All(r => r.Body.SequenceEqual(batch.Body)), "Retry body changed");
            check(backend.Accepted.Count == before + 1 && agent.Buffer.Count == 0, "Duplicate created an additional accepted scan");
            return new { attempts = attempts.Length, acceptedOnce = true, exactBytes = true };
        });
        await run("retry_after_blocks_early_engine_requests", async () =>
        {
            backend.Script(scans, _ => FakeServer.Problem(HttpStatusCode.TooManyRequests, "rate_limited", "120"));
            agent.Time.Advance(TimeSpan.FromHours(25));
            await agent.Step(2);
            check(agent.Engine.State == AgentState.Backoff && agent.Buffer.Count == 1, "429 did not enter backoff with buffered scan");
            var until = agent.State.GetTime(StateKeys.BackoffUntil);
            check(until == agent.Time.GetUtcNow().AddSeconds(120), "Retry-After deadline changed");
            var requests = server.Requests;
            agent.Time.Advance(TimeSpan.FromSeconds(119));
            await agent.Step(3);
            check(server.Requests == requests, "Agent sent requests before Retry-After deadline");
            backend.ClearScripts();
            agent.Time.Advance(TimeSpan.FromSeconds(2));
            await agent.Step(4);
            check(agent.Buffer.Count == 0, "Agent did not recover after Retry-After");
            return new { retryAfterSeconds = 120, earlyNetworkRequests = 0 };
        });
        await run("proxy_failure_preserves_queue_and_reconnects_without_direct_fallback", async () =>
        {
            agent.Proxy = proxy.Origin.ToString();
            agent.Restart();
            var before = proxy.Connects;
            agent.State.SetTime(StateKeys.LastCheckInAt, agent.Time.GetUtcNow().AddHours(-5));
            await Drain();
            check(proxy.Connects > before, "Engine did not use explicit proxy");
            proxy.Mode = "auth";
            var requests = server.Requests;
            agent.Time.Advance(TimeSpan.FromHours(25));
            await agent.Step(2);
            check(server.Requests == requests && agent.Buffer.Count >= 1, "407 bypassed proxy or lost buffered data");
            var retained = agent.Buffer.Count;
            proxy.Mode = "tunnel";
            await Drain();
            check(!proxy.AuthorizationSeen, "CONNECT exposed application authorization");
            return new { queuedDuring407 = retained, recovered = true, directFallback = false };
        });
        server.Offline = false;
        server.LoseAfterProcessingPath = null;
        proxy.Mode = "tunnel";
        backend.ClearScripts();
        check(backend.SchemaViolations.Count == 0, "Synthetic backend recorded a schema violation");
    }
}
