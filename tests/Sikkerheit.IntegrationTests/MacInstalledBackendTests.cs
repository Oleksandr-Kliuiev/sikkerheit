using System.Collections.Concurrent;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sikkerheit.Contracts;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Explicit installed macOS launchd agent to real API/PostgreSQL over normally trusted tailnet HTTPS.</summary>
public sealed class MacInstalledBackendTests(PostgresFixture postgres)
{
    public static bool Enabled => Environment.GetEnvironmentVariable("SIKKERHEIT_MAC_INSTALLED_ROOT") is not null;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit installed Mac mini enrollment lab only")]
    public async Task Installed_macOS_agent_registers_retries_delivers_and_obeys_revocation()
    {
        var root = Path.GetFullPath(Environment.GetEnvironmentVariable("SIKKERHEIT_MAC_INSTALLED_ROOT")!);
        Assert.Contains("macos-enrollment-", root, StringComparison.Ordinal);
        using var settings = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(root, "listener.json"), Ct));
        var s = settings.RootElement; var origin = new Uri(s.GetProperty("origin").GetString()!);
        var address = IPAddress.Parse(s.GetProperty("listenAddress").GetString()!);
        var peer = IPAddress.Parse(s.GetProperty("allowedPeer").GetString()!);
        Assert.Equal("https", origin.Scheme); Assert.EndsWith(".ts.net", origin.Host);
        Assert.StartsWith("100.", address.ToString()); Assert.StartsWith("100.", peer.ToString());
        var control = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false"; f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false"; f.Settings["AteraTickets:Enabled"] = "false";
        });
        await host.MoveToAsync(DateTimeOffset.UtcNow);
        var (_, enrollmentKey) = await host.CreateKeyAsync("Mac mini installed-agent lab");
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(config =>
        {
            config["activeCheckIds"] = new JsonArray(AgentPlatforms.Checks("macos").Append("WIN-011").Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            config["agent"]!["scanJitterMinutes"] = 0;
        })).Status);
        using var certificate = X509Certificate2.CreateFromPemFile(Path.Combine(root, "tls/server.pem"), Path.Combine(root, "tls/server.key"));
        var chain = new X509Certificate2Collection(); chain.ImportFromPemFile(Path.Combine(root, "tls/server.pem"));
        chain.Remove(certificate);
        var builder = WebApplication.CreateSlimBuilder(); builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(address, origin.Port, l => l.UseHttps(o =>
        { o.ServerCertificate = certificate; o.ServerCertificateChain = chain; o.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; })));
        await using var bridge = builder.Build();
        using var api = host.Factory.CreateClient(new() { BaseAddress = new Uri("https://localhost"), HandleCookies = false });
        var scans = new ConcurrentQueue<ScanAttempt>(); var requests = new ConcurrentDictionary<string, int>();
        var firstLost = 0; var finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<object> State()
        {
            await using var scope = await host.Scopes.OrganizationAsync(host.Org, Ct);
            var devices = await scope.Db.Devices.AsNoTracking().ToListAsync(Ct);
            return new { devices = devices.Count, platform = devices.SingleOrDefault()?.Platform,
                status = devices.SingleOrDefault()?.Status, configSchemaVersion = devices.SingleOrDefault()?.ConfigSchemaVersion,
                declaredChecks = JsonSerializer.Deserialize<string[]>(devices.SingleOrDefault()?.SupportedCheckIds ?? "[]"),
                lastAcceptedSequence = devices.SingleOrDefault()?.LastAcceptedSequence ?? 0,
                uniqueBatches = await scope.Db.ScanBatches.CountAsync(Ct),
                agentObservations = await scope.Db.Observations.CountAsync(o => o.Source == "agent", Ct),
                agentAssessments = await scope.Db.Assessments.CountAsync(a => a.CheckId.StartsWith("MAC-"), Ct),
                sessions = await scope.Db.AgentSessions.CountAsync(Ct),
                scanAttempts = scans.Count, duplicateReceipts = scans.Count(x => x.Duplicate),
                droppedResponses = Volatile.Read(ref firstLost), requests = requests.ToDictionary() };
        }
        async Task Revoke()
        {
            var device = await host.ReadAsync(db => db.Db.Devices.SingleAsync(Ct));
            var reply = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/devices/{device.Id}/revoke", new { });
            Assert.Equal(HttpStatusCode.NoContent, reply.Status);
        }
        bridge.Run(async context =>
        {
            if (!Equals(context.Connection.RemoteIpAddress?.MapToIPv4(), peer)) { context.Response.StatusCode = 403; return; }
            host.Clock.Set(DateTimeOffset.UtcNow);
            var path = context.Request.Path.Value!;
            if (path.StartsWith("/lab/", StringComparison.Ordinal))
            {
                if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(context.Request.Headers["X-Lab-Control"].ToString()),
                    System.Text.Encoding.UTF8.GetBytes(control))) { context.Response.StatusCode = 403; return; }
                if (path == "/lab/state" && context.Request.Method == "GET")
                    await context.Response.WriteAsJsonAsync(await State(), context.RequestAborted);
                else if (path == "/lab/revoke" && context.Request.Method == "POST")
                {
                    await Revoke();
                    await context.Response.WriteAsJsonAsync(new { revoked = true }, context.RequestAborted);
                }
                else if (path == "/lab/finish" && context.Request.Method == "POST")
                { await context.Response.WriteAsJsonAsync(new { recorded = true }, context.RequestAborted); finished.TrySetResult(); }
                else context.Response.StatusCode = 404;
                return;
            }
            if (!path.StartsWith("/api/v1/agent/", StringComparison.Ordinal)) { context.Response.StatusCode = 404; return; }
            requests.AddOrUpdate(path, 1, (_, n) => n + 1);
            using var body = new MemoryStream(); await context.Request.Body.CopyToAsync(body, context.RequestAborted);
            if (body.Length > 262144) { context.Response.StatusCode = 413; return; }
            var bytes = body.ToArray();
            using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method), path);
            request.Content = new ByteArrayContent(bytes);
            foreach (var header in context.Request.Headers)
            {
                if (header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) || header.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
                if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
                    request.Content.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }
            using var response = await api.SendAsync(request, context.RequestAborted);
            var responseBytes = await response.Content.ReadAsByteArrayAsync(context.RequestAborted);
            if (path.EndsWith("/scans", StringComparison.Ordinal) && response.IsSuccessStatusCode)
            {
                using var batch = JsonDocument.Parse(bytes); using var receipt = JsonDocument.Parse(responseBytes);
                scans.Enqueue(new(batch.RootElement.GetProperty("scanId").GetGuid(), batch.RootElement.GetProperty("sequence").GetInt64(),
                    Convert.ToHexStringLower(SHA256.HashData(bytes)), receipt.RootElement.GetProperty("duplicate").GetBoolean()));
                if (Interlocked.CompareExchange(ref firstLost, 1, 0) == 0) { context.Abort(); return; }
            }
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers.Concat(response.Content.Headers))
                if (!header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) context.Response.Headers[header.Key] = header.Value.ToArray();
            await context.Response.Body.WriteAsync(responseBytes, context.RequestAborted);
        });
        await bridge.StartAsync(Ct);
        await Private(root, "secrets.json", JsonSerializer.Serialize(new { origin = origin.ToString(), enrollmentKey, controlToken = control }));
        await Private(root, "backend-ready.json", JsonSerializer.Serialize(new { ready = true, certificateSha256 = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)),
            origin = origin.ToString(), liveApiAndPostgres = true, productionUsed = false }));
        try
        {
            await finished.Task.WaitAsync(TimeSpan.FromMinutes(25), Ct);
            var attempts = scans.ToArray(); Assert.True(attempts.Length >= 3);
            Assert.Equal(2, attempts.Select(x => x.ScanId).Distinct().Count());
            Assert.Contains(attempts, x => x.Duplicate);
            Assert.All(attempts.GroupBy(x => x.ScanId), group => Assert.Single(group.Select(x => x.BodySha256).Distinct()));
            await using var scope = await host.Scopes.OrganizationAsync(host.Org, Ct);
            var device = await scope.Db.Devices.SingleAsync(Ct);
            Assert.Equal("macos", device.Platform); Assert.Equal("revoked", device.Status); Assert.Equal(2, device.LastAcceptedSequence);
            Assert.Equal(2, await scope.Db.ScanBatches.CountAsync(Ct));
            Assert.Equal(20, await scope.Db.Observations.CountAsync(o => o.Source == "agent", Ct));
            Assert.True(await scope.Db.AgentSessions.CountAsync(Ct) >= 2);
            var assessments = await scope.Db.Assessments.Where(a => a.CheckId.StartsWith("MAC-")).ToListAsync(Ct);
            Assert.Equal(20, assessments.Count);
            Assert.Empty(host.Factory.Graph.Requests);
            await Private(root, "backend-result.json", JsonSerializer.Serialize(new { passed = true, state = await State(),
                attempts, softwareKey = device.KeyProtection, realSsoMfa = false, productionUsed = false }));
        }
        finally { await bridge.StopAsync(Ct); }
    }

    private sealed record ScanAttempt(Guid ScanId, long Sequence, string BodySha256, bool Duplicate);
    private static async Task Private(string root, string name, string value)
    {
        var path = Path.Combine(root, name); await File.WriteAllTextAsync(path, value, Ct);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
