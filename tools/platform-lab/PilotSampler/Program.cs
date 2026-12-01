using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;

// Samples one explicitly selected agent process and only its specified database. No installation/process control.
const string Usage = "PilotSampler --pid N --agent-assembly PATH --agent-executable PATH --database PATH --output NEW_DIRECTORY --run-id UUID [--duration-seconds 14400] [--interval-seconds 10]";
if (args.Length == 1 && args[0] == "--help") { Console.WriteLine(Usage); return 0; }
try { return await Run(args); }
catch (Exception error)
{
    // Exception messages may include private paths. Detailed native proofs remain in the owner's private directory.
    Console.Error.WriteLine("pilot_sampler_failed:" + error.GetType().Name); return 1;
}

static async Task<int> Run(string[] args)
{
    if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS()) throw new ArgumentException("Native Windows/macOS only");
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    string[] accepted = ["--pid", "--agent-assembly", "--agent-executable", "--database", "--output", "--run-id", "--duration-seconds", "--interval-seconds"];
    if (args.Length % 2 != 0) throw new ArgumentException("Option values required");
    for (var i = 0; i < args.Length; i += 2)
        if (!accepted.Contains(args[i]) || !options.TryAdd(args[i], args[i + 1])) throw new ArgumentException("Unknown or duplicate option");
    string Required(string key) => options.TryGetValue(key, out var value) ? value : throw new ArgumentException("Required option missing");
    int Integer(string key, int fallback) => options.TryGetValue(key, out var value)
        ? int.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture) : fallback;
    if (!int.TryParse(Required("--pid"), NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid <= 0
        || !Guid.TryParse(Required("--run-id"), out var run) || run == Guid.Empty) throw new ArgumentException("Invalid process/run identity");
    var seconds = Integer("--duration-seconds", 14400); var interval = Integer("--interval-seconds", 10);
    if (seconds is < 5 or > 14400 || interval is < 1 or > 60) throw new ArgumentException("Invalid sample interval");
    var assembly = Path.GetFullPath(Required("--agent-assembly"));
    var executable = Path.GetFullPath(Required("--agent-executable"));
    var database = Path.GetFullPath(Required("--database"));
    var output = Path.GetFullPath(Required("--output"));
    if (!File.Exists(assembly) || !File.Exists(executable) || !File.Exists(database)
        || Directory.Exists(output) || File.Exists(output)
        || Path.GetFileName(assembly) != "Sikkerheit.Agent.dll" || !PathsEqual(Path.GetDirectoryName(assembly), Path.GetDirectoryName(executable)!)
        || !string.Equals(Path.GetFileNameWithoutExtension(executable), "Sikkerheit.Agent", StringComparison.OrdinalIgnoreCase))
        throw new ArgumentException("Existing agent paths and a new output directory required");
    using var process = Process.GetProcessById(pid);
    process.Refresh();
    if (process.HasExited || !PathsEqual(process.MainModule?.FileName, executable)) throw new ArgumentException("Selected process is not the specified agent executable");
    var processStart = process.StartTime.ToUniversalTime();
    var hash = Hash(assembly); var executableHash = Hash(executable);
    Directory.CreateDirectory(output);
    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(output, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    File.Copy(assembly, Path.Combine(output, "agent.dll"), overwrite: false);
    var started = DateTimeOffset.UtcNow; var watch = Stopwatch.StartNew(); var samples = 0; double? first = null;
    var optionsStream = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.Read };
    if (!OperatingSystem.IsWindows()) optionsStream.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    await using var stream = new FileStream(Path.Combine(output, "pilot-samples.jsonl"), optionsStream);
    await using var writer = new StreamWriter(stream);
    try
    {
        while (true)
        {
            process.Refresh();
            if (process.HasExited || process.StartTime.ToUniversalTime() != processStart || !PathsEqual(process.MainModule?.FileName, executable)
                || Hash(assembly) != hash || Hash(executable) != executableHash) throw new InvalidOperationException("Agent stopped or changed");
            var queue = ReadQueueBytes(database);
            var size = new[] { database, database + "-wal", database + "-shm" }.Sum(p => File.Exists(p) ? new FileInfo(p).Length : 0);
            var elapsed = watch.Elapsed.TotalSeconds; first ??= elapsed;
            var sample = new { runId = run.ToString(), agentSha256 = hash, pid, elapsedSeconds = elapsed,
                at = DateTimeOffset.UtcNow, healthy = true, workingSetBytes = process.WorkingSet64,
                queueBytes = queue, databaseBytes = size, cpuSeconds = process.TotalProcessorTime.TotalSeconds,
                privateBytes = process.PrivateMemorySize64, threads = process.Threads.Count };
            await writer.WriteLineAsync(JsonSerializer.Serialize(sample)); await writer.FlushAsync(); samples++;
            // Leave one second of margin for the small difference between the two sampled clocks.
            if (elapsed - first.Value >= seconds + 1) break;
            var remaining = first.Value + seconds + 1 - watch.Elapsed.TotalSeconds;
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(0.01, Math.Min(interval, remaining))));
        }
        Receipt(true, null); Console.WriteLine("pilot_resource_sampling_complete_requires_fault_proofs_and_review"); return 0;
    }
    catch (Exception error) { Receipt(false, error.GetType().Name); throw; }

    void Receipt(bool passed, string? errorType)
    {
        var receipt = new { passed, errorType, runId = run.ToString(), platform = OperatingSystem.IsWindows() ? "windows" : "macos",
            runtime = "agent_process", installedServiceVerified = false, processId = pid, processStartedAt = processStart,
            agentFile = "agent.dll", agentSha256 = hash, executableSha256 = executableHash, startedAt = started,
            finishedAt = DateTimeOffset.UtcNow, requestedSeconds = seconds, observedSeconds = watch.Elapsed.TotalSeconds - first.GetValueOrDefault(),
            samples, healthScope = "process_and_readonly_storage", includesChildProcessResources = false,
            faultMatrixExecuted = false, longTermStabilityVerified = false };
        File.WriteAllText(Path.Combine(output, "pilot-resource-receipt.json"), JsonSerializer.Serialize(receipt, new JsonSerializerOptions { WriteIndented = true }));
    }
}

static long ReadQueueBytes(string path)
{
    var connectionString = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false, DefaultTimeout = 2 };
    using var connection = new SqliteConnection(connectionString.ToString()); connection.Open();
    using var command = connection.CreateCommand(); command.CommandText = "SELECT COALESCE(SUM(bytes),0) FROM batch"; command.CommandTimeout = 2;
    return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture);
}

static string Hash(string path)
{
    using var file = File.OpenRead(path); return Convert.ToHexStringLower(SHA256.HashData(file));
}

static bool PathsEqual(string? actual, string expected) => actual is not null && string.Equals(Path.GetFullPath(actual), expected,
    OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
