using System.Text.RegularExpressions;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Hardware UUID is used locally in the installation-salted HMAC only; never stored or transmitted raw.</summary>
public sealed partial class MacIdentity(IMacCommands commands) : IMachineIdentityReader, IOsVolumeResolver
{
    public MachineIdentityRaw Read()
    {
        var result = commands.Run("/usr/sbin/ioreg", CancellationToken.None, "-rd1", "-c", "IOPlatformExpertDevice");
        var match = PlatformUuid().Match(result.Output);
        if (result.ExitCode != 0 || !match.Success || !Guid.TryParse(match.Groups[1].Value, out var uuid)
            || uuid == Guid.Empty || uuid == Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff"))
            throw new InvalidOperationException("macOS hardware identity unavailable");
        var canonical = uuid.ToString("D");
        return new MachineIdentityRaw(canonical, "macos:" + canonical);
    }

    public VolumeRef? Resolve() => null; // Every MAC check has a device subject, not a Windows volume GUID.

    [GeneratedRegex("\"IOPlatformUUID\"\\s*=\\s*\"([a-fA-F0-9-]{36})\"")]
    private static partial Regex PlatformUuid();
}
