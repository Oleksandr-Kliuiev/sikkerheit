using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tests;

public sealed class PosixStatusPublisherTests
{
    public static bool UnprivilegedPosix => (OperatingSystem.IsMacOS() || OperatingSystem.IsLinux()) && PosixStatusFile.EffectiveUid != 0;
    public static bool IsPosix => OperatingSystem.IsMacOS() || OperatingSystem.IsLinux();
    private static LocalAgentStatus Snapshot => new(1, DateTimeOffset.UtcNow, Environment.ProcessId, "0.3.3", "active", "unknown", true, false, null, null, 1);

    [Fact]
    public void Disabled_publication_does_not_touch_or_encode_status()
    {
        var publisher = new PosixStatusPublisher(false, NullLogger<PosixStatusPublisher>.Instance);
        publisher.Publish(Snapshot with { AgentVersion = null! });
    }

    [Fact(SkipUnless = nameof(UnprivilegedPosix), Skip = "Native non-root POSIX refusal, no system directories are written")]
    public void Publication_failure_cannot_stop_the_agent_or_flood_private_errors()
    {
        var log = new CaptureLog(); var publisher = new PosixStatusPublisher(true, log);
        publisher.Publish(Snapshot); publisher.Publish(Snapshot);
        Assert.Single(log.Warnings);
        Assert.Contains("UnauthorizedAccessException", log.Warnings[0]);
        Assert.DoesNotContain("/Library", log.Warnings[0]);
        Assert.DoesNotContain("/run", log.Warnings[0]);
    }

    [Fact(SkipUnless = nameof(IsPosix), Skip = "Native fstat/statx and ACL ABI, read-only root directory")]
    public void Native_root_directory_guard_accepts_real_kernel_metadata()
    {
        using var handle = new SafeFileHandle((IntPtr)NativeOpen("/", 0), true);
        Assert.False(handle.IsInvalid);
        Guard.Invoke(null, [handle, true]);
    }

    [Fact(SkipUnless = nameof(UnprivilegedPosix), Skip = "Native refusal of a temporary file owned by the ordinary user")]
    public void Native_guard_rejects_user_owned_status()
    {
        var path = Path.GetTempFileName();
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read);
            var error = Assert.Throws<TargetInvocationException>(() => Guard.Invoke(null, [handle, false]));
            Assert.IsType<UnauthorizedAccessException>(error.InnerException);
        }
        finally { File.Delete(path); }
    }
    private static MethodInfo Guard => typeof(PosixStatusFile).GetMethod("Verify", BindingFlags.NonPublic | BindingFlags.Static)!;
    [DllImport("libc", EntryPoint = "open", SetLastError = true)] private static extern int NativeOpen(string path, int flags);

    private sealed class CaptureLog : ILogger<PosixStatusPublisher>
    {
        internal readonly List<string> Warnings = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
        { if (level == LogLevel.Warning) Warnings.Add(formatter(state, error)); }
    }
}
