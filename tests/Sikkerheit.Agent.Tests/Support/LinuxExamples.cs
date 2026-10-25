using Sikkerheit.Agent.Collectors.Linux;

namespace Sikkerheit.Agent.Tests.Support;

internal sealed class LinuxExamples : ILinuxSystem
{
    internal Dictionary<string, LinuxCommandResult> Commands { get; } = new(StringComparer.Ordinal);
    internal Dictionary<string, string?> Files { get; } = new(StringComparer.Ordinal);
    public string Architecture { get; set; } = "x64";
    internal bool Efi { get; set; } = true;
    internal byte[]? SecureBoot { get; set; } = [7, 0, 0, 0, 1];
    public LinuxExamples()
    {
        Files["/etc/os-release"] = "ID=pop\nVERSION_ID=\"24.04\"";
        Files["/etc/machine-id"] = "123456789abcdef0123456789abcdef0";
        Files["/proc/sys/kernel/osrelease"] = "6.8.0-generic";
        foreach (var key in new[] { "kernel/kptr_restrict", "kernel/dmesg_restrict", "kernel/yama/ptrace_scope", "fs/protected_hardlinks", "fs/protected_symlinks" })
            Files["/proc/sys/" + key] = "1";
        Files["/sys/module/apparmor/parameters/enabled"] = "Y";
        Files["/sys/kernel/security/apparmor/profiles"] = "profile1 (enforce)\nprofile2 (complain)";
        Set("/usr/bin/lsblk", ["--json", "--paths", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINTS"], 0,
            """{"blockdevices":[{"name":"/dev/a","type":"part","fstype":"crypto_LUKS","mountpoints":[null],"children":[{"name":"/dev/mapper/a","type":"crypt","fstype":"ext4","mountpoints":["/"]}]}]}""");
        Set("/usr/sbin/ufw", ["status"], 0, "Status: active");
        Set("/usr/sbin/sshd", ["-T"], 0, "permitrootlogin prohibit-password\npasswordauthentication no\npubkeyauthentication yes\npermitemptypasswords no\nmaxauthtries 6\nhostkey /private/one\nhostkey /private/two");
        Set("/usr/bin/apt-config", ["shell", "PERIODIC", "APT::Periodic::Enable", "UPDATE", "APT::Periodic::Update-Package-Lists", "UPGRADE", "APT::Periodic::Unattended-Upgrade"], 0, "PERIODIC='1'\nUPDATE='1'\nUPGRADE='1'");
        Set("/usr/bin/systemctl", ["show", "apt-daily-upgrade.timer", "--property=LoadState,ActiveState,UnitFileState"], 0, "LoadState=loaded\nActiveState=active\nUnitFileState=enabled");
        Set("/usr/bin/timedatectl", ["show", "--property=NTPSynchronized", "--value"], 0, "yes");
        Set("/usr/bin/getent", ["group", "sudo"], 0, "sudo:x:27:alice,bob");
        Set("/usr/bin/getent", ["group", "wheel"], 2, "");
        Set("/usr/bin/systemd-analyze", ["cat-config", "systemd/journald.conf"], 0, "[Journal]\nStorage=persistent");
        Set("/usr/bin/systemctl", ["show", "auditd.service", "--property=LoadState,ActiveState,UnitFileState"], 0, "LoadState=loaded\nActiveState=active\nUnitFileState=enabled");
    }
    internal void Set(string exe, string[] args, int code, string output, bool denied = false) => Commands[exe + "\n" + string.Join('\n', args)] = new(code, output, denied);
    public LinuxCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments) =>
        Commands.GetValueOrDefault(executable + "\n" + string.Join('\n', arguments), new LinuxCommandResult(127, ""));
    public string? ReadText(string path) => Files.GetValueOrDefault(path);
    public byte[]? ReadBytes(string path) => SecureBoot;
    public bool DirectoryExists(string path) => path == "/sys/firmware/efi" ? Efi : true;
    public (long Total, long Free) RootDisk() => (100_000_000_000, 10_000_000_000);
}
