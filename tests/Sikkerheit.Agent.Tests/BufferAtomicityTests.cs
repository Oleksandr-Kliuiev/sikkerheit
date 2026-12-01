using Microsoft.Data.Sqlite;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Tests;

public sealed class BufferAtomicityTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sikkerheit-atomicity-" + Guid.NewGuid().ToString("N"));
    public BufferAtomicityTests() => Directory.CreateDirectory(_root);
    public void Dispose() => Directory.Delete(_root, true);
    private static BufferedBatch Batch(long sequence) => new(Guid.NewGuid().ToString(), sequence, DateTimeOffset.UtcNow, new byte[64], 0);

    [Fact]
    public void Corrupted_database_is_not_replaced_and_failed_open_releases_the_file()
    {
        var path = Path.Combine(_root, "broken.db"); var bytes = Enumerable.Repeat((byte)0xA5, 4096).ToArray();
        File.WriteAllBytes(path, bytes);
        for (var i = 0; i < 5; i++) Assert.Throws<SqliteException>(() => _ = new AgentDatabase(path));
        Assert.Equal(bytes, File.ReadAllBytes(path));
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Assert.Equal(4096, exclusive.Length);
    }

    [Fact]
    public void Failed_sequence_write_rolls_back_the_packet_and_allows_a_clean_retry()
    {
        var path = Path.Combine(_root, "agent.db"); var db = new AgentDatabase(path); var state = new AgentStateStore(db);
        var buffer = new BatchBuffer(db, state);
        using var connection = new SqliteConnection("Data Source=" + path + ";Pooling=False"); connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "CREATE TRIGGER fail_state BEFORE INSERT ON kv WHEN NEW.key='lastAssignedSequence' BEGIN SELECT RAISE(ABORT,'synthetic fault'); END";
        command.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow));
        Assert.Equal(0, buffer.Count); Assert.Equal(0, state.GetLong(StateKeys.LastAssignedSequence));
        command.CommandText = "DROP TRIGGER fail_state"; command.ExecuteNonQuery();
        buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow);
        Assert.Equal(1, buffer.Count); Assert.Equal(2, buffer.NextSequence(0));
    }

    [Fact]
    public void Out_of_order_packets_do_not_rewind_sequence_after_database_reopen()
    {
        var path = Path.Combine(_root, "agent.db"); var db = new AgentDatabase(path); var state = new AgentStateStore(db);
        var buffer = new BatchBuffer(db, state);
        buffer.Enqueue(Batch(2), 1048576, 7, DateTimeOffset.UtcNow); buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow);
        var reopened = new AgentDatabase(path); var reopenedState = new AgentStateStore(reopened);
        var other = new BatchBuffer(reopened, reopenedState);
        Assert.Equal(3, other.NextSequence(0)); Assert.Equal(new long[] { 1, 2 }, other.All().Select(b => b.Sequence));
    }

    [Fact]
    public void Duplicate_packet_does_not_advance_sequence_or_change_original_bytes()
    {
        var db = new AgentDatabase(Path.Combine(_root, "agent.db")); var state = new AgentStateStore(db); var buffer = new BatchBuffer(db, state);
        var first = Batch(1); buffer.Enqueue(first, 1048576, 7, DateTimeOffset.UtcNow);
        Assert.Throws<SqliteException>(() => buffer.Enqueue(Batch(1), 1048576, 7, DateTimeOffset.UtcNow));
        Assert.Equal(2, buffer.NextSequence(0)); Assert.Equal(first.Body, Assert.Single(buffer.All()).Body);
    }
}
