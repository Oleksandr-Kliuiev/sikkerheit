using Sikkerheit.Host.Operations;

namespace Sikkerheit.UnitTests.Operations;

public sealed class LocalFileRetentionTests
{
    [Fact]
    public async Task Quarantine_age_starts_at_the_move_and_only_expired_orphans_are_purged()
    {
        var root = Path.Combine(Path.GetTempPath(), "sikkerheit-files-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new LocalFileStore(root);
            await store.PutAsync("reports", "org/file.html", "test"u8.ToArray(), "text/html", TestContext.Current.CancellationToken);
            File.SetLastWriteTimeUtc(Path.Combine(root, "reports/org/file.html"), DateTime.UtcNow.AddDays(-100));
            await store.MoveAsync("reports", "org/file.html", "restore-orphans/org/file.html", TestContext.Current.CancellationToken);
            LocalFileRetention.Purge(root, DateTimeOffset.UtcNow);
            Assert.NotNull(await store.GetAsync("reports", "restore-orphans/org/file.html", TestContext.Current.CancellationToken));
            LocalFileRetention.Purge(root, DateTimeOffset.UtcNow.AddDays(31));
            Assert.Null(await store.GetAsync("reports", "restore-orphans/org/file.html", TestContext.Current.CancellationToken));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }

    [Fact]
    public async Task Local_store_refuses_parent_traversal_and_symlink_escape()
    {
        var root = Path.Combine(Path.GetTempPath(), "sikkerheit-path-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "reports"));
        var store = new LocalFileStore(root);
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.GetAsync("reports", "../../private", TestContext.Current.CancellationToken));
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateSymbolicLink(Path.Combine(root, "reports/link"), Path.GetTempPath());
                await Assert.ThrowsAsync<InvalidOperationException>(() => store.GetAsync("reports", "link/private", TestContext.Current.CancellationToken));
            }
        }
        finally { Directory.Delete(root, true); }
    }
}
