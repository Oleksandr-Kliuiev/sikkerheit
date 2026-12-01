using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sikkerheit.Agent.Tests;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class AuditApi
{
    internal static int SeedAgent(string root)
    {
        var origin = Program.Profile(root)["origin"]!.GetValue<string>().TrimEnd('/');
        using var service = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent");
        var expected = "\"C:\\Program Files\\Sikkerheit\\Agent\\Sikkerheit.Agent.exe\" \"--Agent:ServerUrl=" + origin + "\" \"--Agent:Proxy=\"";
        if (service?.GetValue("ImagePath") as string != expected) throw new InvalidDataException("Only the exact owned installed agent may receive a canary");
        var canary = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "audit-canaries.private.json")))!["enrollmentKey"]!.GetValue<string>();
        if (!Regex.IsMatch(canary, "^sikk_[A-Za-z0-9_-]{43}$")) throw new InvalidDataException("Invalid lab canary");
        File.WriteAllText(@"C:\ProgramData\Sikkerheit\Agent\enrollment.key", canary, new System.Text.UTF8Encoding(false));
        Program.Save(root, "key-seeded", new { passed = true, secretInCommandLine = false, secretPassedThroughPowerShell = false });
        return 0;
    }

    internal static async Task Run(string root)
    {
        var port = Program.Profile(root)["loopbackPort"]!.GetValue<int>();
        var server = new FakeServer(() => DateTimeOffset.UtcNow) { MinimumAgentVersion = "0.3.3" };
        var key = FakeServer.NewEnrollmentKey();
        server.ValidKeys.Add(key);
        var canaries = new HashSet<string>(StringComparer.Ordinal) { key };
        var sids = new HashSet<string>(StringComparer.Ordinal);
        Program.Save(root, "audit-canaries.private", new { enrollmentKey = key, secrets = canaries, memberSids = sids });
        using var invoker = new HttpMessageInvoker(server);
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        Program.Save(root, "api-ready", new { ready = true, port, pid = Environment.ProcessId, at = DateTimeOffset.UtcNow });
        while (!File.Exists(Path.Combine(root, "stop-api.flag")))
        {
            var pending = listener.GetContextAsync();
            while (!pending.IsCompleted && !File.Exists(Path.Combine(root, "stop-api.flag"))) await Task.Delay(100);
            if (!pending.IsCompleted) break;
            var context = await pending;
            try
            {
                if (File.Exists(Path.Combine(root, "revoke-agent.flag")))
                    foreach (var device in server.Devices.Values) device.Revoked = true;
                var path = context.Request.Url!.AbsolutePath;
                if (context.Request.HttpMethod != "POST" || !path.StartsWith("/api/v1/agent/", StringComparison.Ordinal)
                    || context.Request.ContentLength64 < 0 || context.Request.ContentLength64 > 262144)
                { context.Response.StatusCode = 404; context.Response.Close(); continue; }
                using var input = new MemoryStream();
                await context.Request.InputStream.CopyToAsync(input);
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://owned-lab.invalid" + path))
                { Content = new ByteArrayContent(input.ToArray()) };
                foreach (string name in context.Request.Headers.Keys)
                {
                    if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) || name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                    var value = context.Request.Headers[name]!;
                    if (!request.Headers.TryAddWithoutValidation(name, value)) request.Content.Headers.TryAddWithoutValidation(name, value);
                    if (name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) && value.StartsWith("Bearer ", StringComparison.Ordinal))
                        canaries.Add(value[7..]);
                }
                using var response = await invoker.SendAsync(request, CancellationToken.None);
                var bytes = await response.Content.ReadAsByteArrayAsync();
                if (path.EndsWith("/sessions", StringComparison.Ordinal) && response.IsSuccessStatusCode)
                    canaries.Add(JsonNode.Parse(bytes)!["accessToken"]!.GetValue<string>());
                if (path.EndsWith("/scans", StringComparison.Ordinal) && response.IsSuccessStatusCode)
                    foreach (Match match in Regex.Matches(System.Text.Encoding.UTF8.GetString(input.ToArray()), @"S-1-(?:5-21|12-1)-[0-9-]+")) sids.Add(match.Value);
                Program.Save(root, "audit-canaries.private", new { enrollmentKey = key, secrets = canaries, memberSids = sids });
                Program.Save(root, "api-state", new
                {
                    requests = server.Requests.Count, signedSessions = server.SessionsCreated,
                    devices = server.Devices.Values.Select(d => new { d.DeviceId, d.Revoked, d.LastAcceptedSequence }),
                    scans = server.Accepted.Select(s => new { deviceId = s["deviceId"]?.GetValue<string>(), sequence = s["sequence"]!.GetValue<long>(),
                        checkCount = s["observations"]!.AsArray().Count,
                        timeouts = s["observations"]!.AsArray().Count(o => o?["reasonCode"]?.GetValue<string>() == "collector_timeout") }),
                    schemaViolations = server.SchemaViolations.Count, canaryCount = canaries.Count,
                });
                context.Response.StatusCode = (int)response.StatusCode;
                context.Response.ContentType = "application/json";
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
                context.Response.Close();
            }
            catch (Exception e) when (e is HttpListenerException or IOException or JsonException or InvalidOperationException)
            {
                Program.Save(root, "api-error", new { type = e.GetType().Name });
                context.Response.Abort();
            }
        }
        listener.Stop();
    }
}
