using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Sikkerheit.Agent.Windows;

/// <summary>A nonpersistent, privileged Windows event. Existing objects are refused to prevent name squatting.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsVerificationSignal : IDisposable
{
    public const string EventName = @"Global\Sikkerheit.Agent.VerifyNow";
    private readonly EventWaitHandle _event;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _worker;

    private WindowsVerificationSignal(EventWaitHandle handle, Action request)
    {
        _event = handle;
        _worker = Task.Run(() =>
        {
            var handles = new WaitHandle[] { _stop.Token.WaitHandle, _event };
            while (WaitHandle.WaitAny(handles) == 1) request();
        });
    }

    public static WindowsVerificationSignal Register(Action request) => Register(EventName, request);

    /// <summary>Signals an existing service event. Access is checked by its Windows DACL.</summary>
    public static bool Request()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var handle = OpenEvent(2, false, EventName);
        return !handle.IsInvalid && SetEvent(handle);
    }

    internal static WindowsVerificationSignal Register(string name, Action request)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        ArgumentNullException.ThrowIfNull(request);
        // SYSTEM and local administrators can signal; ordinary users receive no access.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;;0x00100002;;;SY)(A;;0x00100002;;;BA)", 1, out var descriptor, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = descriptor };
            var native = CreateEvent(ref attributes, false, false, name);
            var error = Marshal.GetLastWin32Error();
            if (native.IsInvalid || error == 183)
            {
                native.Dispose();
                throw new Win32Exception(error == 183 ? 183 : error);
            }
            var handle = new EventWaitHandle(false, EventResetMode.AutoReset) { SafeWaitHandle = native };
            return new WindowsVerificationSignal(handle, request);
        }
        finally { LocalFree(descriptor); }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _worker.GetAwaiter().GetResult();
        _event.Dispose();
        _stop.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr SecurityDescriptor; public int InheritHandle; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW")]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, int revision, out IntPtr descriptor, out int size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateEventW")]
    private static extern SafeWaitHandle CreateEvent(ref SecurityAttributes attributes, bool manualReset, bool initialState, string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "OpenEventW")]
    private static extern SafeWaitHandle OpenEvent(uint access, bool inheritHandle, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetEvent(SafeWaitHandle handle);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
