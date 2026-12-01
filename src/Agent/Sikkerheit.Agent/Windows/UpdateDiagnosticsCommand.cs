using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using Sikkerheit.Agent.Collectors.Updates;

namespace Sikkerheit.Agent.Windows;

/// <summary>Explicit operator command, before service/config/identity initialization. No scheduled scans are added.</summary>
public static class UpdateDiagnosticsCommand
{
    public static int Run(string[] args)
    {
        var worker = args.Length == 2 && args[0] == "--diagnose-updates-worker" && args[1] is "cached" or "online";
        var online = args.Length == 2 && args[0] == "--diagnose-updates" && args[1] == "--online";
        var cached = args.Length == 1 && args[0] == "--diagnose-updates"
            || args.Length == 2 && args[0] == "--diagnose-updates" && args[1] == "--cached";
        if (!worker && !online && !cached)
        {
            Console.Error.WriteLine("invalid_update_diagnostic_arguments");
            return 1;
        }
        var now = DateTimeOffset.UtcNow;
        var requestedOnline = online || worker && args[1] == "online";
        if (!OperatingSystem.IsWindows())
        {
            Print(UpdateDiagnostics.Build(UpdateDiagnostics.Failure("unsupported", "windows_required"), requestedOnline, now));
            return 2;
        }
        if (RuntimeInformation.OSArchitecture != RuntimeInformation.ProcessArchitecture
            || RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
        {
            Print(UpdateDiagnostics.Build(UpdateDiagnostics.Failure("unsupported", "native_windows_64_required"), requestedOnline, now));
            return 2;
        }
        if (worker)
        {
            WindowsUpdateReport? report = null;
            // WUA requires STA. The parent process owns a hard deadline even if this thread never returns.
            var thread = new Thread(() =>
            {
                try
                {
                    if (OperatingSystem.IsWindows())
                        report = UpdateDiagnostics.Build(WindowsUpdateSearch.Read(args[1] == "online"), args[1] == "online", DateTimeOffset.UtcNow);
                }
                catch { report = UpdateDiagnostics.Build(UpdateDiagnostics.Failure("failed", "wua_reader_failed"), args[1] == "online", DateTimeOffset.UtcNow); }
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();
            Print(report!);
            return 0;
        }
        try
        {
            var start = WorkerStart(online);
            var report = RunIsolated(start, online, TimeSpan.FromSeconds(online ? 120 : 60));
            Print(report);
            return ExitCode(report);
        }
        catch
        {
            Print(UpdateDiagnostics.Build(UpdateDiagnostics.Failure("failed", "update_diagnostic_worker_failed"), online, now));
            return 2;
        }
    }

    public static int ExitCode(WindowsUpdateReport report) => report.SearchComplete && report.AssessmentStatus != "unknown" ? 0 : 2;

    public static WindowsUpdateReport RunIsolated(ProcessStartInfo start, bool online, TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(3)) throw new ArgumentOutOfRangeException(nameof(timeout));
        start.UseShellExecute = false;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        start.CreateNoWindow = true;
        var startedAt = DateTimeOffset.UtcNow;
        using var process = Process.Start(start) ?? throw new InvalidOperationException();
        using var deadline = new CancellationTokenSource(timeout);
        try
        {
            var stdout = BoundedRead(process.StandardOutput, deadline.Token);
            var stderr = BoundedRead(process.StandardError, deadline.Token);
            Task.WhenAll(process.WaitForExitAsync(deadline.Token), stdout, stderr).WaitAsync(timeout).GetAwaiter().GetResult();
            if (process.ExitCode != 0) throw new InvalidDataException();
            var report = JsonSerializer.Deserialize<WindowsUpdateReport>(stdout.GetAwaiter().GetResult(), UpdateDiagnostics.JsonOptions)
                ?? throw new InvalidDataException();
            if (report.SchemaVersion != "sikkerheit-windows-update-diagnostic-v1" || report.Mode != (online ? "online" : "cached")
                || report.SourceSelection != "default_configured_service" || report.SearchCriteria != UpdateDiagnostics.Criteria
                || report.CapturedAt < startedAt.AddMinutes(-5) || report.CapturedAt > DateTimeOffset.UtcNow.AddMinutes(5)
                || report.Updates is null || report.Updates.Length > UpdateDiagnostics.MaximumUpdates)
                throw new InvalidDataException();
            // Rebuild all claims/counters instead of trusting serialized worker conclusions.
            var rebuilt = UpdateDiagnostics.Build(new UpdateSearchSnapshot(report.SearchStatus, report.ReportedUpdateCount,
                report.WarningCount, report.MetadataComplete, report.Truncated, report.Updates, report.RebootRequired,
                report.LastAutomaticSearchSuccessAt, report.WsusConfigured, report.ErrorCode), online, report.CapturedAt);
            return rebuilt;
        }
        catch (Exception error)
        {
            var timedOut = deadline.IsCancellationRequested || error is TimeoutException;
            deadline.Cancel();
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            if (!process.WaitForExit(5000)) throw new InvalidOperationException("diagnostic_worker_exit_unconfirmed");
            return UpdateDiagnostics.Build(UpdateDiagnostics.Failure(timedOut ? "timed_out" : "failed",
                timedOut ? "wua_search_timeout" : "invalid_update_diagnostic_worker_result"), online, DateTimeOffset.UtcNow);
        }
    }

    private static async Task<string> BoundedRead(StreamReader stream, CancellationToken cancellation)
    {
        var buffer = new char[4096];
        var output = new System.Text.StringBuilder();
        int read;
        while ((read = await stream.ReadAsync(buffer.AsMemory(), cancellation)) != 0)
        {
            if (output.Length + read > 2 * 1024 * 1024) throw new InvalidDataException();
            output.Append(buffer, 0, read);
        }
        return output.ToString();
    }

    private static ProcessStartInfo WorkerStart(bool online)
    {
        var path = Environment.ProcessPath ?? throw new InvalidOperationException();
        var start = new ProcessStartInfo(path);
        if (Path.GetFileNameWithoutExtension(path).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Assembly.GetEntryAssembly()!.Location);
        start.ArgumentList.Add("--diagnose-updates-worker");
        start.ArgumentList.Add(online ? "online" : "cached");
        foreach (var key in start.Environment.Keys.Where(key => key.StartsWith("DOTNET_", StringComparison.OrdinalIgnoreCase)
                     || key.StartsWith("CORECLR_", StringComparison.OrdinalIgnoreCase) || key.StartsWith("COMPLUS_", StringComparison.OrdinalIgnoreCase)).ToArray())
            start.Environment.Remove(key);
        return start;
    }

    private static void Print(WindowsUpdateReport report) => Console.WriteLine(JsonSerializer.Serialize(report, UpdateDiagnostics.JsonOptions));
}
