using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Sikkerheit.Agent.Storage;

if (args.Length != 2 || args[0] is not ("run" or "writer")) return 2;
var root = Path.GetFullPath(args[1]);
var marker = Path.Combine(root, ".sikkerheit-fault-lab");
if (args[0] == "writer")
{
    if (!File.Exists(marker)) return 2;
    var db = new AgentDatabase(Path.Combine(root, "crash.db"));
    var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
    for (var sequence = buffer.NextSequence(0); sequence < 500; sequence++)
    {
        buffer.Enqueue(Batch(sequence, 65536), 64 * 1048576, 7, DateTimeOffset.UtcNow);
        if (sequence == 2) { Console.WriteLine("ready"); Console.Out.Flush(); }
    }
    return 0;
}
if (Directory.Exists(root) || File.Exists(root)) return 2;
Directory.CreateDirectory(root);
if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
File.WriteAllText(marker, "Isolated agent storage laboratory; never point at installed agent data.");
var cases = new List<object>();
var identity = Guid.NewGuid().ToString();
try
{
    var path = Path.Combine(root, "full.db"); var db = new AgentDatabase(path);
    var state = new AgentStateStore(db); state.Set("faultLabIdentity", identity);
    var buffer = new BatchBuffer(db, state); buffer.Enqueue(Batch(1, 64), 1048576, 7, DateTimeOffset.UtcNow);
    var full = false;
    try
    {
        db.InTransaction((connection, transaction) =>
        {
            using var command = connection.CreateCommand(); command.Transaction = transaction;
            command.CommandText = "PRAGMA page_count"; var pages = Convert.ToInt64(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
            command.CommandText = "PRAGMA max_page_count=" + (pages + 1).ToString(System.Globalization.CultureInfo.InvariantCulture); command.ExecuteScalar();
            command.CommandText = "UPDATE kv SET value='2' WHERE key='lastAssignedSequence'; INSERT INTO batch(scan_id,sequence,completed_at,body,bytes) VALUES('full',2,'2026-10-23T00:00:00Z',zeroblob(1048576),1048576)";
            command.ExecuteNonQuery();
        });
    }
    catch (SqliteException error) when (error.SqliteErrorCode == 13) { full = true; }
    Require(full && buffer.Count == 1 && buffer.NextSequence(0) == 2 && state.Get("faultLabIdentity") == identity);
    Integrity(path); cases.Add(new { name = "sqlite_full_actual_code_13", passed = true, fault = "connection page limit; not physical disk exhaustion" });

    using (var read = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
    {
        read.Open(); using var command = read.CreateCommand(); command.CommandText = "DELETE FROM batch";
        var denied = false;
        try { command.ExecuteNonQuery(); } catch (SqliteException error) when (error.SqliteErrorCode == 8) { denied = true; }
        Require(denied && buffer.Count == 1);
    }
    cases.Add(new { name = "sqlite_read_only_actual_code_8", passed = true, fault = "SQLite read-only handle; not OS ACL qualification" });

    for (var attempt = 0; attempt < 8; attempt++)
    {
        var work = Path.Combine(root, "crash-" + attempt); Directory.CreateDirectory(work);
        File.Copy(marker, Path.Combine(work, ".sikkerheit-fault-lab"));
        var crashPath = Path.Combine(work, "crash.db"); var crashDb = new AgentDatabase(crashPath); var crashState = new AgentStateStore(crashDb);
        crashState.Set("faultLabIdentity", identity); var crashBuffer = new BatchBuffer(crashDb, crashState);
        crashBuffer.Enqueue(Batch(1, 65536), 64 * 1048576, 7, DateTimeOffset.UtcNow);
        var start = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        if (string.Equals(Path.GetFileNameWithoutExtension(Environment.ProcessPath), "dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        start.ArgumentList.Add("writer"); start.ArgumentList.Add(work);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Child did not start");
        try
        {
            Require(await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)) == "ready");
            await Task.Delay(attempt * 3 + 1);
            Require(!child.HasExited); child.Kill(entireProcessTree: true);
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally { if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync(); } }
        var recovered = new AgentDatabase(crashPath); var recoveredState = new AgentStateStore(recovered);
        var recoveredBuffer = new BatchBuffer(recovered, recoveredState); var rows = recoveredBuffer.All();
        Require(rows.Count >= 2 && rows.Select(b => b.Sequence).SequenceEqual(Enumerable.Range(1, rows.Count).Select(n => (long)n)));
        Require(recoveredBuffer.NextSequence(0) == rows.Count + 1 && recoveredState.Get("faultLabIdentity") == identity);
        Require(rows.All(r => r.Body.Length == 65536)); Integrity(crashPath);
        cases.Add(new { name = "abrupt_writer_exit_" + attempt, passed = true, recoveredPackets = rows.Count });
    }
    await File.WriteAllTextAsync(Path.Combine(root, "result.json"), JsonSerializer.Serialize(new
    {
        status = "passed", platform = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
        architecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(), processId = Environment.ProcessId,
        total = cases.Count, cases, limits = new[] { "Own disposable data only", "Agent storage runtime, not an installed service",
            "No actual disk exhaustion or OS ACL qualification", "Delivery/idempotency is qualified by the API tests separately" },
    }, new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine("PASS: " + Path.Combine(root, "result.json")); return 0;
}
catch (Exception error)
{
    await File.WriteAllTextAsync(Path.Combine(root, "failure.json"), JsonSerializer.Serialize(new { status = "failed", type = error.GetType().Name, cases }));
    Console.Error.WriteLine(error.GetType().Name + ": " + error.Message); return 1;
}

static BufferedBatch Batch(long sequence, int bytes) => new(Guid.NewGuid().ToString(), sequence, DateTimeOffset.UtcNow, new byte[bytes], 0);
static void Require(bool passed) { if (!passed) throw new InvalidDataException("Fault invariant did not hold"); }
static void Integrity(string path)
{
    using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
    connection.Open(); using var command = connection.CreateCommand(); command.CommandText = "PRAGMA integrity_check";
    Require((string?)command.ExecuteScalar() == "ok");
}
