using System.Text.RegularExpressions;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Linux;

namespace Sikkerheit.Agent.Linux;

/// <summary>machine-id stays local; only the existing installation-salted HMAC is transmitted.</summary>
public sealed partial class LinuxIdentity(ILinuxSystem system) : IMachineIdentityReader, IOsVolumeResolver
{
    public MachineIdentityRaw Read()
    {
        var id = system.ReadText("/etc/machine-id");
        if (id is null || !MachineId().IsMatch(id) || id.All(c => c == '0') || id.All(c => c == 'f'))
            throw new InvalidOperationException("Linux machine identity unavailable");
        return new MachineIdentityRaw(null, "linux:" + id);
    }
    public VolumeRef? Resolve() => null;
    [GeneratedRegex("^[0-9a-f]{32}$")] private static partial Regex MachineId();
}
