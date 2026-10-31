using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Fusion-only TLS bridge to the actual API pipeline and an exclusive disposable PostgreSQL database.</summary>
public sealed class WindowsNativeBridgeTests(PostgresFixture postgres)
{
    public static bool Enabled => Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_PIPELINE_ROOT") is not null;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit separate native Fusion lab only")]
    public async Task Native_Windows_runtime_delivers_real_facts_retries_without_duplicates_and_builds_a_report()
    {
        var root = Environment.GetEnvironmentVariable("SIKKERHEIT_NATIVE_PIPELINE_ROOT")!;
        Assert.Contains("windows-pipeline-", Path.GetFullPath(root), StringComparison.Ordinal);
        await using var host = await AgentHost.StartAsync(postgres, f =>
        {
            f.Settings["Jobs:Enabled"] = "false";
            f.Settings["Jobs:SchedulerEnabled"] = "false";
            f.Settings["Assurance:Enabled"] = "false";
            f.Settings["AteraTickets:Enabled"] = "false";
        });
        await host.MoveToAsync(DateTimeOffset.UtcNow);
        var policy = await host.NewPolicyAsync(configuration =>
        {
            configuration["activeCheckIds"] = new JsonArray(AgentPlatforms.Checks("windows").Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
            configuration["agent"]!["scanJitterMinutes"] = 0;
        });
        Assert.Equal(HttpStatusCode.Created, policy.Status);
        using var cert = X509Certificate2.CreateFromPemFile(Path.Combine(root, "tls/server.pem"), Path.Combine(root, "tls/server.key"));
        using var ca = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(root, "tls/lab-ca.cer"));
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Parse("192.168.32.1"), 55463, listen => listen.UseHttps(cert)));
        await using var bridge = builder.Build();
        using var client = host.Factory.CreateClient(new() { BaseAddress = new Uri("https://localhost"), HandleCookies = false });
        var scanResponses = 0;
        bridge.Run(async context =>
        {
            if (context.Connection.RemoteIpAddress?.MapToIPv4().ToString() != "192.168.32.128"
                || !context.Request.Path.StartsWithSegments("/api/v1/agent"))
            {
                context.Response.StatusCode = 403; return;
            }
            using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method), context.Request.Path + context.Request.QueryString);
            request.Content = new ByteArrayContent(await ReadAsync(context.Request.Body, context.RequestAborted));
            foreach (var header in context.Request.Headers)
            {
                if (header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)
                    || header.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
                if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
                    request.Content.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }
            using var response = await client.SendAsync(request, context.RequestAborted);
            context.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers.Concat(response.Content.Headers))
                if (!header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                    context.Response.Headers[header.Key] = header.Value.ToArray();
            await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
            if (context.Request.Path == "/api/v1/agent/scans" && response.IsSuccessStatusCode)
                Interlocked.Increment(ref scanResponses);
        });
        await bridge.StartAsync(Ct);
        await PrivateAsync(root, "connection.json", JsonSerializer.Serialize(new
        {
            serverUrl = "https://192.168.32.1:55463", caSha256 = Convert.ToHexStringLower(SHA256.HashData(ca.RawData)),
        }));
        await PrivateAsync(root, "enrollment.key", host.KeySecret);
        await PrivateAsync(root, "bridge-ready.json", JsonSerializer.Serialize(new { organizationId = host.Org, port = 55463 }));
        var deadline = DateTimeOffset.UtcNow.AddMinutes(10);
        Guid? device = null;
        var secondRequested = false;
        Dictionary<Guid, string>? firstHistory = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var devices = await host.ReadAsync(s => s.Db.Devices.AsNoTracking().ToListAsync(Ct));
            if (devices.Count == 1 && device is null)
            {
                device = devices[0].Id;
                await RequestScanAsync(host, device.Value);
            }
            if (device is not null && Volatile.Read(ref scanResponses) >= 2 && !secondRequested)
            {
                firstHistory = await HashesAsync(host);
                Assert.Equal(AgentPlatforms.Checks("windows").Count(), firstHistory.Count);
                await RequestScanAsync(host, device.Value);
                secondRequested = true;
            }
            if (devices.Count == 1 && devices[0].LastAcceptedSequence == 2 && Volatile.Read(ref scanResponses) >= 3) break;
            await Task.Delay(1000, Ct);
        }
        Assert.True(secondRequested);
        Assert.NotNull(device);
        Assert.Equal(2, (await host.DeviceAsync(device.Value)).LastAcceptedSequence);
        var finalHistory = await HashesAsync(host);
        Assert.Equal(2 * AgentPlatforms.Checks("windows").Count(), finalHistory.Count);
        Assert.All(firstHistory!, p => Assert.Equal(p.Value, finalHistory[p.Key]));
        var prefix = $"/api/v1/organizations/{host.Org}";
        var current = await AllPagesAsync(host.Admin, prefix + "/assessments?scope=current&limit=100");
        var history = await AllPagesAsync(host.Admin, prefix + "/assessments?scope=all&limit=100");
        var windows = history.Where(x => x.GetProperty("checkId").GetString()!.StartsWith("WIN-", StringComparison.Ordinal)).ToList();
        Assert.Equal(46, windows.Count);
        Assert.Equal(46, windows.Select(x => x.GetProperty("id").GetGuid()).Distinct().Count());
        Assert.Equal(23, current.Count(x => x.GetProperty("checkId").GetString()!.StartsWith("WIN-", StringComparison.Ordinal)));
        var nativeFinished = DateTimeOffset.UtcNow;
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Oslo");
        var (year, week) = ReportPeriod.WeekOf(zone, nativeFinished);
        var period = ReportPeriod.Week(zone, year, week);
        await host.MoveToAsync(period.End.AddHours(7)); // Only the lab backend advances to accept a completed-week report.
        var report = await host.Admin.PostAsync(prefix + "/reports", new { periodStart = period.Start, periodEnd = period.End, format = "html", kind = "weekly" });
        Assert.Equal(HttpStatusCode.Accepted, report.Status);
        await host.RunJobsAsync();
        var id = report.Body.GetProperty("id").GetGuid();
        var downloaded = await host.Admin.DownloadAsync(prefix + $"/reports/{id}/download");
        Assert.Equal(HttpStatusCode.OK, downloaded.Status);
        Assert.Contains("text/html", downloaded.Headers["Content-Type"], StringComparison.Ordinal);
        Assert.DoesNotContain("<script", downloaded.Text, StringComparison.OrdinalIgnoreCase);
        await File.WriteAllBytesAsync(Path.Combine(root, "native-report.private.html"), downloaded.Body, Ct);
        await PrivateAsync(root, "bridge-result.json", JsonSerializer.Serialize(new
        {
            passed = true, organizationId = host.Org, deviceId = device, uniqueBatches = 2,
            successfulScanResponses = scanResponses, windowsObservations = finalHistory.Count,
            firstHistoryRowsPreserved = firstHistory!.Count, currentRows = current.Count, historicalRows = history.Count,
            windowsCurrentRows = 23, windowsHistoricalRows = 46, reportBytes = downloaded.Body.Length,
            reportSha256 = Convert.ToHexStringLower(SHA256.HashData(downloaded.Body)),
            apiTransport = "Real Fusion HTTPS to a lab Kestrel bridge and actual ASP.NET API pipeline",
            syntheticReportClock = true, realSsoMfa = false, productionVpsOrM365Used = false,
        }));
        Assert.Empty(host.Factory.Graph.Requests);
        await bridge.StopAsync(Ct);
    }

    private static async Task RequestScanAsync(AgentHost host, Guid device)
    {
        var reply = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/devices/{device}/scan-requests",
            new { idempotencyKey = Guid.NewGuid(), reason = "verify_remediation" }, "ScanRequest");
        Assert.Equal(HttpStatusCode.Accepted, reply.Status);
    }

    private static async Task<Dictionary<Guid, string>> HashesAsync(AgentHost host)
    {
        await using var scope = await host.Scopes.OrganizationAsync(host.Org, Ct);
        await using var command = new NpgsqlCommand("select id,md5(row_to_json(o)::text) from observation o where source='agent'", scope.Connection, scope.Transaction);
        await using var reader = await command.ExecuteReaderAsync(Ct);
        var result = new Dictionary<Guid, string>();
        while (await reader.ReadAsync(Ct)) result.Add(reader.GetGuid(0), reader.GetString(1));
        return result;
    }

    private static async Task<List<JsonElement>> AllPagesAsync(StaffClient admin, string path)
    {
        var result = new List<JsonElement>();
        string? cursor = null;
        do
        {
            var page = await admin.GetAsync(path + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
            Assert.Equal(HttpStatusCode.OK, page.Status);
            result.AddRange(page.Body.GetProperty("items").EnumerateArray().Select(x => x.Clone()));
            cursor = page.Body.GetProperty("nextCursor").GetString();
        } while (cursor is not null);
        return result;
    }

    private static async Task<byte[]> ReadAsync(Stream stream, CancellationToken ct)
    {
        using var buffer = new MemoryStream(); await stream.CopyToAsync(buffer, ct); return buffer.ToArray();
    }

    private static async Task PrivateAsync(string root, string name, string text)
    {
        var path = Path.Combine(root, name);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using var file = new FileStream(path, options);
        await using var writer = new StreamWriter(file); await writer.WriteAsync(text.AsMemory(), Ct);
    }
}
