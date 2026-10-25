using System.Net.Http.Headers;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Text;
using System.Text.Json;

// Loads the installed production composition, never substitutes its certificate callback or handler.
if (args.Length != 2 || !OperatingSystem.IsWindows()) return 2;
var payload = Path.GetFullPath(args[0]);
var root = Path.GetFullPath(args[1]);
AssemblyLoadContext.Default.Resolving += (_, name) =>
{
    var path = Path.Combine(payload, name.Name + ".dll");
    return File.Exists(path) ? AssemblyLoadContext.Default.LoadFromAssemblyPath(path) : null;
};
var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.Combine(payload, "Sikkerheit.Agent.dll"));
var optionsType = assembly.GetType("Sikkerheit.Agent.Runtime.AgentOptions", throwOnError: true)!;
var factory = assembly.GetType("AgentHost", throwOnError: true)!
    .GetMethod("CreateHttpClient", BindingFlags.NonPublic | BindingFlags.Static)!;
using var cases = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "probe-cases.json")));
var results = new List<object>();
var allPassed = true;
foreach (var scenario in cases.RootElement.EnumerateArray())
{
    var name = scenario.GetProperty("name").GetString()!;
    var options = Activator.CreateInstance(optionsType)!;
    optionsType.GetProperty("ServerUrl")!.SetValue(options, scenario.GetProperty("url").GetString());
    if (scenario.TryGetProperty("proxy", out var proxy))
        optionsType.GetProperty("Proxy")!.SetValue(options, proxy.GetString());
    using var http = (HttpClient)factory.Invoke(null, [options])!;
    http.Timeout = TimeSpan.FromSeconds(12);
    var started = DateTimeOffset.UtcNow;
    int? status = null;
    string? error = null;
    string? encoding = null;
    string? retryAfter = null;
    bool gzipBytes = false;
    try
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/agent/challenges")
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes("{\"purpose\":\"enroll\"}")),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.SendAsync(request);
        status = (int)response.StatusCode;
        encoding = string.Join(",", response.Content.Headers.ContentEncoding);
        retryAfter = response.Headers.RetryAfter?.ToString();
        var body = await response.Content.ReadAsByteArrayAsync();
        gzipBytes = body.Length > 2 && body[0] == 0x1f && body[1] == 0x8b;
    }
    catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException)
    {
        var messages = new List<string>();
        for (Exception? e = exception; e is not null; e = e.InnerException)
            messages.Add(e.GetType().Name + ": " + e.Message);
        error = string.Join(" -> ", messages);
    }
    var expectedStatus = scenario.TryGetProperty("status", out var expected) ? expected.GetInt32() : (int?)null;
    var expectedError = scenario.TryGetProperty("errorContains", out var text) ? text.GetString() : null;
    var passed = expectedStatus is not null ? status == expectedStatus : status is null && error is not null
        && (expectedError is null || error.Contains(expectedError, StringComparison.OrdinalIgnoreCase));
    if (scenario.TryGetProperty("rawGzip", out var gzip) && gzip.GetBoolean()) passed &= gzipBytes;
    if (scenario.TryGetProperty("retryAfter", out var wait)) passed &= retryAfter == wait.GetString();
    allPassed &= passed;
    results.Add(new { name, passed, status, error, encoding, retryAfter, gzipBytes, startedAt = started,
        seconds = (DateTimeOffset.UtcNow - started).TotalSeconds });
}
var result = new { passed = allPassed, architecture = RuntimeInformation.ProcessArchitecture.ToString(),
    account = Environment.UserName, productionHttpFactory = factory.DeclaringType!.FullName + "." + factory.Name,
    completedAt = DateTimeOffset.UtcNow, cases = results };
File.WriteAllText(Path.Combine(root, "network-probes.json"), JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Network probes: {(allPassed ? "PASS" : "FAIL")}, {results.Count} cases");
return allPassed ? 0 : 1;
