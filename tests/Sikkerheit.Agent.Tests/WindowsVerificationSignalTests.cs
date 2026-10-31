using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class WindowsVerificationSignalTests
{
    public static bool IsPrivilegedWindows => OperatingSystem.IsWindows() && IsAdministrator();

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsAdministrator() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)
        || WindowsIdentity.GetCurrent().IsSystem;

    [Fact(SkipUnless = nameof(IsPrivilegedWindows), Skip = "Requires an elevated Windows session")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public async Task Native_event_accepts_privileged_signal_and_refuses_existing_name()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = @"Local\Sikkerheit.Test." + Guid.NewGuid().ToString("N");
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = WindowsVerificationSignal.Register(name, () => completion.TrySetResult());
        var collision = Assert.Throws<Win32Exception>(() => WindowsVerificationSignal.Register(name, () => { }));
        Assert.Contains(collision.NativeErrorCode, new[] { 5, 183 });
        using var signal = OpenEvent(2, false, name);
        Assert.False(signal.IsInvalid);
        Assert.True(SetEvent(signal));
        await completion.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "OpenEventW")]
    private static extern SafeWaitHandle OpenEvent(uint access, bool inherit, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetEvent(SafeWaitHandle handle);
}
