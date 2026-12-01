using System.Diagnostics;
using System.Runtime.InteropServices;
using Sikkerheit.Agent.MacOS;

namespace Sikkerheit.Agent.Tests;

public sealed class MacVerificationSignalTests
{
    public static bool IsMac => OperatingSystem.IsMacOS();

    [Fact(SkipUnless = nameof(IsMac), Skip = "Darwin SIGUSR1 and native root-service signal transport")]
    public async Task Real_Darwin_signal_calls_handler_without_terminating_the_test_process()
    {
        if (!OperatingSystem.IsMacOS()) return;
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = MacVerificationSignal.Register(() => completion.TrySetResult());
        using var process = Process.Start(new ProcessStartInfo("/bin/kill")
        {
            ArgumentList = { "-USR1", Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture) },
            UseShellExecute = false,
        })!;
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, process.ExitCode);
        await completion.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
    }
}
