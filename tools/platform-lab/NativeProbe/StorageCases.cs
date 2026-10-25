using Microsoft.Data.Sqlite;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.NativeProbe;

internal static class StorageCases
{
    internal static object Run(string root)
    {
        var cases = new List<object>(); var failed = 0;
        void Check(string name, Action body)
        {
            try { body(); cases.Add(new { name, passed = true }); }
            catch (Exception e) { failed++; cases.Add(new { name, passed = false, errorType = e.GetType().Name, detail = e.Message }); }
        }
        static void Require(bool value) { if (!value) throw new InvalidDataException("Storage assertion failed"); }
        static void Denied(Action action)
        {
            try { action(); } catch (SqliteException) { return; }
            throw new InvalidDataException("Expected SQLite rejection");
        }
        BufferedBatch Batch(long seq) => new(Guid.NewGuid().ToString(), seq, DateTimeOffset.UtcNow, new byte[4096], 0);
        Check("invalid_database_refused_without_replacement", () =>
        {
            var path = Path.Combine(root, "corrupt.db"); var bytes = Enumerable.Repeat((byte)0xA5, 4096).ToArray();
            File.WriteAllBytes(path, bytes); Denied(() => _ = new AgentDatabase(path)); Require(File.ReadAllBytes(path).SequenceEqual(bytes));
        });
        Check("duplicate_sequence_is_atomic", () =>
        {
            var db = new AgentDatabase(Path.Combine(root, "duplicate.db")); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
            var first = Batch(1); buffer.Enqueue(first, 1048576, 7, DateTimeOffset.UtcNow);
            Denied(() => buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow));
            Require(buffer.Count == 1 && buffer.Oldest()!.ScanId == first.ScanId && buffer.NextSequence(0) == 2);
        });
        Check("write_fault_rolls_back_packet_and_sequence", () =>
        {
            var path = Path.Combine(root, "fault.db"); var db = new AgentDatabase(path); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
            using var connection = new SqliteConnection("Data Source=" + path + ";Pooling=False"); connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "CREATE TRIGGER fail_state BEFORE INSERT ON kv WHEN NEW.key='lastAssignedSequence' BEGIN SELECT RAISE(ABORT,'synthetic write fault'); END";
            command.ExecuteNonQuery();
            Denied(() => buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow));
            Require(buffer.Count == 0 && buffer.NextSequence(0) == 1);
            command.CommandText = "DROP TRIGGER fail_state"; command.ExecuteNonQuery();
            buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow); Require(buffer.Count == 1 && buffer.NextSequence(0) == 2);
        });
        Check("out_of_order_insert_does_not_rewind_next_sequence", () =>
        {
            var db = new AgentDatabase(Path.Combine(root, "order.db")); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
            buffer.Enqueue(Batch(2), 1048576, 7, DateTimeOffset.UtcNow); buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow);
            Require(buffer.NextSequence(0) == 3 && buffer.All().Select(b => b.Sequence).SequenceEqual(new long[] { 1, 2 }));
        });
        Check("buffer_quota_is_counted_and_survives_reopen", () =>
        {
            var path = Path.Combine(root, "quota.db"); var db = new AgentDatabase(path); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
            for (var i = 1; i <= 100; i++) buffer.Enqueue(Batch(i), 16384, 7, DateTimeOffset.UtcNow);
            Require(buffer.Count == 4 && buffer.Bytes == 16384 && buffer.DroppedBatchCount == 96);
            var reopened = new BatchBuffer(new AgentDatabase(path), state); Require(reopened.Count == 4 && reopened.NextSequence(0) == 101);
        });
        Check("read_only_connection_cannot_change_queue", () =>
        {
            var path = Path.Combine(root, "readonly.db"); var db = new AgentDatabase(path); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
            buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow);
            using var connection = new SqliteConnection("Data Source=" + path + ";Mode=ReadOnly;Pooling=False"); connection.Open();
            using var command = connection.CreateCommand(); command.CommandText = "DELETE FROM batch"; Denied(() => command.ExecuteNonQuery());
            Require(buffer.Count == 1);
        });
        return new { passed = failed == 0, total = cases.Count, failed, cases };
    }
}
