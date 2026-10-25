using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors.Linux;

public static class LinuxCollectors
{
    public static IReadOnlyList<ICollector> Create(ILinuxSystem system) =>
        Enumerable.Range(1, 12).Select(n => (ICollector)new Collector($"LIN-{n:000}", system)).ToArray();

    private sealed class Collector(string id, ILinuxSystem system) : CollectorBase(id)
    {
        public override CollectorOutcome Collect(CollectionContext context) => CheckId switch
        {
            "LIN-001" => Disk(system),
            "LIN-002" => LinuxStorageFacts.Encryption(system.Run("/usr/bin/lsblk", context.Cancellation, "--json", "--paths", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS")),
            "LIN-003" => LinuxConfigurationFacts.Firewall(system, context.Cancellation),
            "LIN-004" => LinuxConfigurationFacts.Ssh(system.Run("/usr/sbin/sshd", context.Cancellation, "-T")),
            "LIN-005" => LinuxConfigurationFacts.Updates(system, context.Cancellation),
            "LIN-006" => LinuxKernelFacts.SecurityModules(system),
            "LIN-007" => LinuxKernelFacts.SecureBoot(system),
            "LIN-008" => LinuxConfigurationFacts.TimeSync(system.Run("/usr/bin/timedatectl", context.Cancellation, "show", "--property=NTPSynchronized", "--value")),
            "LIN-009" => LinuxKernelFacts.Hardening(system),
            "LIN-010" => LinuxKernelFacts.Inventory(system),
            "LIN-011" => LinuxConfigurationFacts.Administrators(system, context.Cancellation),
            "LIN-012" => LinuxConfigurationFacts.Audit(system, context.Cancellation),
            _ => CollectorOutcome.Unavailable(ReasonCodes.Unsupported),
        };
    }

    private static CollectorOutcome Disk(ILinuxSystem system)
    {
        var (total, free) = system.RootDisk();
        if (total <= 0 || free < 0 || free > total) return CollectorOutcome.Unavailable(ReasonCodes.TemporaryError);
        return CollectorOutcome.Collected(new JsonObject { ["totalBytes"] = total, ["freeBytes"] = free });
    }

    internal static CollectorOutcome Unavailable(LinuxCommandResult result) => CollectorOutcome.Unavailable(
        result.PermissionDenied ? ReasonCodes.PermissionDenied : result.ExitCode == 127 ? ReasonCodes.Unsupported : ReasonCodes.TemporaryError);
}
