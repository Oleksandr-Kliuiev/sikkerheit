using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Collectors.Windows;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Contracts;
using Sikkerheit.NativeProbe;

if (args.Length is not (2 or 4) || args[0] is not ("collect" or "collect-new" or "resource" or "storage")) return 2;
var newOnly = args[0] == "collect-new";
var durationSeconds = 1800;
if (args.Length == 4 && (args[0] != "resource" || args[2] != "--duration-seconds"
    || !int.TryParse(args[3], out durationSeconds) || durationSeconds is < 30 or > 14400)) return 2;
if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS()) return 2;
var root = Path.GetFullPath(args[1]);
if (Directory.Exists(root)) return 2;
Directory.CreateDirectory(root);
if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var platform = OperatingSystem.IsWindows() ? "windows" : "macos";
async Task Collect(string name)
{
    IReadOnlyList<ICollector> collectors;
    var audited = new QualificationCommands();
    VolumeRef? volume;
    if (OperatingSystem.IsWindows())
    {
        var readers = WindowsReaderFactory.Create(); collectors = CollectorSet.Create(readers); volume = newOnly ? null : readers.OsVolume.Resolve();
    }
    else if (OperatingSystem.IsMacOS()) { collectors = MacCollectors.Create(newOnly ? audited : new MacCommands()); volume = null; }
    else throw new PlatformNotSupportedException();
    if (newOnly) collectors = collectors.Where(c => c.CheckId is "WIN-024" or "MAC-009" or "MAC-010").ToArray();
    var start = DateTimeOffset.UtcNow;
    var runner = new CollectorRunner();
    var items = await runner.RunAsync(collectors, new(start, volume, CancellationToken.None), CollectorLimits.Default);
    var end = DateTimeOffset.UtcNow;
    var configuration = new AgentConfiguration(1, 1, AgentPlatforms.Checks(platform).ToArray(), 24, 4, 0,
        262144, 104857600, 7, 0, null, "0.3.3", null, end);
    var batch = new ScanBatchBuilder(new ContractSchemas(), NullLogger<ScanBatchBuilder>.Instance)
        .Build(configuration, items, volume, new string('a', 64), "0.3.3", 1, start, end, null)
        ?? throw new InvalidDataException("Native batch rejected");
    var parsed = JsonNode.Parse(batch.Body)!;
    var replacements = items.Where(i => i.Outcome.IsCollected && parsed["observations"]!.AsArray()
        .Single(x => x!["checkId"]!.GetValue<string>() == i.Collector.CheckId)!["collectionStatus"]!.GetValue<string>() != "collected").Select(i => i.Collector.CheckId).ToArray();
    await Write(name, new { platform, batch = parsed, abandoned = runner.AbandonedCount, replacements,
        qualification = newOnly ? audited.Context() : null,
        outcomes = items.Select(i => new { checkId = i.Collector.CheckId, collected = i.Outcome.IsCollected, i.Outcome.ReasonCode }) });
}
async Task Write(string name, object value)
{
    var path = Path.Combine(root, name + ".json");
    await File.WriteAllTextAsync(path, JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }));
    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
}
if (args[0] == "storage")
{
    var result = StorageCases.Run(root); await Write("storage", result);
    return JsonSerializer.SerializeToElement(result).GetProperty("passed").GetBoolean() ? 0 : 1;
}
await Collect("native");
if (args[0] is "collect" or "collect-new") return 0;
await Write("storage", StorageCases.Run(root));
var data = Path.Combine(root, "resource.db");
var db = new AgentDatabase(data); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
var watch = Stopwatch.StartNew();
var samples = new List<object>();
var nextCollect = TimeSpan.FromMinutes(1); var nextSample = TimeSpan.Zero;
long inserted = 0, removed = 0; var maxWorkingSet = 0L; var maxPrivateBytes = 0L; var maxDatabase = 0L;
using var process = Process.GetCurrentProcess(); var startCpu = process.TotalProcessorTime;
await Write("resource-started", new { pid = Environment.ProcessId, durationSeconds, startedAt = DateTimeOffset.UtcNow,
    platform, nativeKeychainUsed = false, nativeCngUsed = false, cloudRequests = false, installedService = false });
while (watch.Elapsed < TimeSpan.FromSeconds(durationSeconds))
{
    var body = new byte[4096]; Random.Shared.NextBytes(body); inserted++;
    buffer.Enqueue(new(Guid.NewGuid().ToString(), inserted, DateTimeOffset.UtcNow, body, 0), 1048576, 7, DateTimeOffset.UtcNow);
    if (watch.Elapsed >= TimeSpan.FromMinutes(15))
        for (var i = 0; i < 2 && buffer.Oldest() is { } oldest; i++) { buffer.Remove(oldest.ScanId); removed++; }
    if (watch.Elapsed >= nextCollect)
    {
        await Collect("native-latest"); nextCollect = watch.Elapsed + TimeSpan.FromMinutes(1);
    }
    if (watch.Elapsed >= nextSample)
    {
        process.Refresh(); var bytes = Directory.EnumerateFiles(root, "resource.db*").Sum(p => new FileInfo(p).Length);
        maxWorkingSet = Math.Max(maxWorkingSet, process.WorkingSet64); maxPrivateBytes = Math.Max(maxPrivateBytes, process.PrivateMemorySize64);
        maxDatabase = Math.Max(maxDatabase, bytes);
        var sample = new { elapsedSeconds = watch.Elapsed.TotalSeconds, at = DateTimeOffset.UtcNow,
            workingSet = process.WorkingSet64, privateBytes = process.PrivateMemorySize64,
            threads = process.Threads.Count, handles = process.HandleCount, cpuSeconds = (process.TotalProcessorTime - startCpu).TotalSeconds,
            queueCount = buffer.Count, queueBytes = buffer.Bytes, databaseBytes = bytes };
        samples.Add(sample);
        await File.AppendAllTextAsync(Path.Combine(root, "resource-samples.private.jsonl"), JsonSerializer.Serialize(sample) + "\n");
        nextSample = watch.Elapsed + TimeSpan.FromSeconds(5);
    }
    await Task.Delay(TimeSpan.FromSeconds(1));
}
var accounting = inserted == removed + buffer.DroppedBatchCount + buffer.Count;
await Write("resource-result", new { passed = accounting && buffer.Bytes <= 1048576 && watch.Elapsed.TotalSeconds >= durationSeconds,
    platform, actualElapsedSeconds = watch.Elapsed.TotalSeconds, sampleCount = samples.Count, inserted, removed,
    dropped = buffer.DroppedBatchCount, remaining = buffer.Count, accounting, maxWorkingSet, maxPrivateBytes,
    maxDatabase, cpuSeconds = (process.TotalProcessorTime - startCpu).TotalSeconds, syntheticQueue = true,
    nativeKeychainUsed = false, nativeCngUsed = false, realSevenDaySoak = false });
return accounting ? 0 : 1;
