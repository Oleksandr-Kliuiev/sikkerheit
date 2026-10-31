using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Darwin SIGUSR1 (30) from launchctl. The root launchd service has no additional listener or credentials.</summary>
[SupportedOSPlatform("macos")]
public static class MacVerificationSignal
{
    public static IDisposable Register(Action request)
    {
        if (!OperatingSystem.IsMacOS()) throw new PlatformNotSupportedException();
        return PosixSignalRegistration.Create((PosixSignal)30, context =>
        {
            context.Cancel = true;
            request();
        });
    }
}
