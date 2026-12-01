using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;

namespace Sikkerheit.Agent.Tests;

/// <summary>Session transitions with fixed read-only sources. These fixtures do not claim a real MDM/pre-login qualification.</summary>
public sealed class MacSessionContextTests
{
    [Fact]
    public void Daemon_reads_adopt_user_bootstrap_before_dropping_root_credentials()
    {
        Assert.Equal(["asuser", "501", "/usr/bin/sudo", "-n", "-H", "-u", "#501", "--",
            "/usr/sbin/sysadminctl", "-screenLock", "status"],
            MacCommands.ConsoleContextArguments(501, "/usr/sbin/sysadminctl", ["-screenLock", "status"]));
        Assert.Throws<CollectorException>(() => MacCommands.ConsoleContextArguments(0, "/usr/sbin/sysadminctl", ["-screenLock", "status"]));
        Assert.Throws<CollectorException>(() => MacCommands.ConsoleContextArguments(501, "/usr/sbin/sysadminctl", ["-screenLock", "off"]));
        Assert.Throws<CollectorException>(() => MacCommands.ConsoleContextArguments(501, "/bin/sh", ["-c", "id"]));
        Assert.Throws<CollectorException>(() => MacCommands.ConsoleContextArguments(501, "/usr/sbin/sysadminctl", ["-screenLock\nstatus"]));
        Assert.False(MacCommands.IsAllowed("/bin/launchctl", ["asuser", "501", "/bin/sh"]));
    }

    [Fact]
    public void A_daemon_before_console_login_does_not_read_root_preferences_as_a_user()
    {
        var source = new SessionCommands("0", "0", "0");
        var result = MacSecurityFacts.ScreenLock(source, CancellationToken.None);
        Assert.False(result.IsCollected); Assert.Equal(0, source.UserReads);
    }

    [Fact]
    public void Switching_console_owner_discards_the_entire_observation()
    {
        var source = new SessionCommands("0", "501", "502");
        var result = MacSecurityFacts.ScreenLock(source, CancellationToken.None);
        Assert.False(result.IsCollected); Assert.Equal(ReasonCodes.TemporaryError, result.ReasonCode);
    }

    [Fact]
    public void Unavailable_user_or_managed_settings_remain_null_without_inventing_effective_MDM_state()
    {
        var source = new SessionCommands("0", "501", "501", denied: true);
        var result = MacSecurityFacts.ScreenLock(source, CancellationToken.None);
        Assert.True(result.IsCollected);
        Assert.Null(result.Evidence!["passwordRequired"]); Assert.Null(result.Evidence["screenSaverIdleSeconds"]);
        Assert.Equal(2, source.UserReads);
    }

    private sealed class SessionCommands(string process, string first, string after, bool denied = false) : IMacCommands
    {
        private int _stat;
        public int UserReads { get; private set; }
        public MacCommandResult Run(string executable, CancellationToken ct, params string[] args) => executable switch
        {
            "/usr/bin/id" => new(0, process),
            "/usr/bin/stat" => new(0, _stat++ == 0 ? first : after),
            "/usr/bin/pmset" => new(0, "AC Power:\n displaysleep 10"),
            _ => throw new InvalidOperationException("Unexpected command"),
        };
        public MacCommandResult RunAsConsoleUser(int uid, string executable, CancellationToken ct, params string[] args)
        {
            Assert.Equal(501, uid); UserReads++;
            return denied ? new(1, "") : executable == "/usr/sbin/sysadminctl" ? new(0, "screenLock delay is immediate") : new(0, "0");
        }
    }
}
