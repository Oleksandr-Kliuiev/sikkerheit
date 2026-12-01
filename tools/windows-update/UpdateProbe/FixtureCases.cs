using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using Sikkerheit.Agent.Collectors.Updates;
using Sikkerheit.Agent.Windows;

// Test fixtures exist in this lab tool only, never in the agent executable or WUA reader.
internal static class FixtureCases
{
    public static int Worker(string mode)
    {
        if (mode == "hang") { Thread.Sleep(Timeout.Infinite); return 1; }
        if (mode == "bad-json") { Console.WriteLine("SYNTHETIC-PRIVATE-CANARY"); return 0; }
        if (mode == "error") { Console.Error.WriteLine("SYNTHETIC-PRIVATE-CANARY"); return 1; }
        if (mode == "oversize") { Console.Write(new string('X', 3 * 1024 * 1024)); return 0; }
        if (mode == "forged")
        {
            var update = new MissingUpdate("00000000-0000-4000-8000-000000000001", 1, "Synthetic update", ["1234567"],
                "important", ["security_updates"], false, false, "can_request");
            var snapshot = new UpdateSearchSnapshot("succeeded", 1, 0, true, false, [update], false, null, false, null);
            var forged = UpdateDiagnostics.Build(snapshot, false, DateTimeOffset.UtcNow) with
                { SourceFreshnessVerified = true, InspectedUpdateCount = 999, InspectedSecurityUpdateCount = 999 };
            Console.WriteLine(JsonSerializer.Serialize(forged, UpdateDiagnostics.JsonOptions));
            return 0;
        }
        return 1;
    }

    public static int Run()
    {
        var results = new List<object>();
        foreach (var mode in new[] { "hang", "bad-json", "error", "oversize", "forged" })
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!);
            if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
            start.ArgumentList.Add("--fixture-worker"); start.ArgumentList.Add(mode);
            var clock = Stopwatch.StartNew();
            var report = UpdateDiagnosticsCommand.RunIsolated(start, false, TimeSpan.FromMilliseconds(1000));
            var valid = mode switch
            {
                "hang" => report.SearchStatus == "timed_out" && clock.Elapsed < TimeSpan.FromSeconds(7),
                "forged" => report.SearchComplete && !report.SourceFreshnessVerified && report.InspectedUpdateCount == 1 && report.InspectedSecurityUpdateCount == 1,
                _ => !report.SearchComplete && report.Updates.Length == 0,
            };
            valid &= !JsonSerializer.Serialize(report).Contains("SYNTHETIC-PRIVATE-CANARY", StringComparison.Ordinal);
            results.Add(new { scenario = mode, passed = valid, elapsedMs = clock.ElapsedMilliseconds, status = report.SearchStatus });
            if (!valid) { Console.WriteLine(JsonSerializer.Serialize(new { passed = false, results })); return 1; }
        }
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, results }));
        return 0;
    }
}
