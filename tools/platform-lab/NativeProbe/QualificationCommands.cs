using System.Security.Principal;
using Sikkerheit.Agent.Collectors.MacOS;

namespace Sikkerheit.NativeProbe;

// Records invocation metadata for this lab only. Production commands and their output handling remain unchanged.
internal sealed class QualificationCommands : IMacCommands
{
    private readonly MacCommands _actual = new();
    private readonly List<object> _consoleReads = [];

    public MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments) =>
        _actual.Run(executable, cancellation, arguments);

    public MacCommandResult RunAsConsoleUser(int uid, string executable, CancellationToken cancellation, params string[] arguments)
    {
        var result = _actual.RunAsConsoleUser(uid, executable, cancellation, arguments);
        _consoleReads.Add(new { uid, executable, arguments, result.ExitCode });
        return result;
    }

    internal object Context()
    {
        string privilege;
        if (OperatingSystem.IsWindows())
        {
            using var current = WindowsIdentity.GetCurrent();
            privilege = current.IsSystem ? "LocalSystem" : "other";
        }
        else if (OperatingSystem.IsMacOS())
            privilege = Run("/usr/bin/id", CancellationToken.None, "-u").Output == "0" ? "root" : "user";
        else throw new PlatformNotSupportedException();
        return new { privilege, processId = Environment.ProcessId, newCollectorsOnly = true,
            consoleReads = _consoleReads, keyStoreUsed = false, serviceInstalled = false };
    }
}
