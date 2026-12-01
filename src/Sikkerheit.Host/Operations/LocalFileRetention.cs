namespace Sikkerheit.Host.Operations;

/// <summary>VPS replacement for the Blob lifecycle of restore-orphans. Normal report/export retention stays in jobs.</summary>
public sealed class LocalFileRetention(IConfiguration configuration, TimeProvider clock, ILogger<LocalFileRetention> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try { Purge(configuration["Storage:LocalDirectory"]!, clock.GetUtcNow()); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                logger.LogError("VPS file-retention sweep failed; inspect storage permissions and monitoring");
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public static void Purge(string root, DateTimeOffset now)
    {
        foreach (var container in FileContainers.All)
        {
            var directory = Path.Combine(root, container, FileContainers.QuarantinePrefix);
            if (!Directory.Exists(directory)) continue;
            foreach (var file in SafeFiles(directory))
            {
                if (File.GetLastWriteTimeUtc(file) < now.UtcDateTime.AddDays(-30)) File.Delete(file);
            }
        }
    }

    private static IEnumerable<string> SafeFiles(string directory)
    {
        if (new DirectoryInfo(directory).LinkTarget is not null) throw new InvalidOperationException("Retention does not follow links");
        foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
        {
            if (new FileInfo(entry).LinkTarget is not null) throw new InvalidOperationException("Retention does not follow links");
            if (Directory.Exists(entry))
                foreach (var child in SafeFiles(entry)) yield return child;
            else yield return entry;
        }
    }
}
