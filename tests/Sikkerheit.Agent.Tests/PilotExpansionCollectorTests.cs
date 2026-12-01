using System.Text.Json;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.MacOS;

namespace Sikkerheit.Agent.Tests;

public sealed class PilotExpansionCollectorTests
{
    [Theory]
    [InlineData("Any", "Any", 0, "TCP", 1, 0)]
    [InlineData("3300-3400", "::/0", 4, "6", 1, 0)]
    [InlineData("445", "10.0.0.0/8", 4, "TCP", 0, 0)]
    [InlineData("3389", "Any", 1, "TCP", 0, 0)]
    [InlineData("3389", "Any", 4, "UDP", 0, 0)]
    [InlineData("443", "Any", 4, "TCP", 0, 0)]
    [InlineData("RPC", "Any", 4, "TCP", 0, 1)]
    [InlineData("5985", "Internet", 4, "TCP", 0, 1)]
    [InlineData("445", "Any", 16, "TCP", 0, 1)]
    public void Firewall_classifies_ranges_profiles_and_unknown_filters(string port, string address, int profiles, string protocol, int broad, int unresolved)
    {
        var raw = JsonSerializer.SerializeToElement(new { complete = true, rules = new[] {
            new { profiles, protocol, ports = new[] { port }, addresses = new[] { address }, filtersComplete = true } } });
        var e = FirewallManagementEvidence.Summarize(raw);
        Assert.Equal(broad, e["broadManagementAllowCount"]!.GetValue<int>());
        Assert.Equal(unresolved, e["unresolvedRuleCount"]!.GetValue<int>());
        Assert.DoesNotContain(address, e.ToJsonString());
    }

    [Theory]
    [InlineData("AC Power:\n displaysleep 10", 600, true)]
    [InlineData("Battery Power:\n displaysleep 2\nAC Power:\n displaysleep 10", 600, true)]
    [InlineData("Battery Power:\n displaysleep 0\nAC Power:\n displaysleep 10", 0, true)]
    [InlineData("Battery Power:\n sleep 2\nAC Power:\n displaysleep 10", null, false)]
    [InlineData("AC Power:\n displaysleep -1", null, false)]
    [InlineData("AC Power:\n displaysleep 999999999", null, false)]
    [InlineData("", null, false)]
    public void Power_timeout_never_uses_only_one_power_profile(string text, int? idle, bool complete) =>
        Assert.Equal((idle, complete), MacSecurityFacts.ParsePower(text));

    [Theory]
    [InlineData("screenLock delay is immediate", true, 0)]
    [InlineData("screenLock delay is off", false, null)]
    [InlineData("screenLock is off", false, null)]
    [InlineData("screenLock delay is 300 seconds", true, 300)]
    [InlineData("screenLock delay is unknown", null, null)]
    [InlineData("screenLock delay is 9999999999 seconds", null, null)]
    [InlineData("screenLock delay is 30 seconds\nPassword is required!", null, null)]
    public void Lock_parser_is_closed(string text, bool? required, int? delay) =>
        Assert.Equal((required, delay), MacSecurityFacts.ParseLock(text));

    [Fact]
    [Invariant("INV-242")]
    public void Another_users_console_never_uses_process_preferences()
    {
        var commands = new DifferentConsole();
        var result = MacSecurityFacts.ScreenLock(commands, TestContext.Current.CancellationToken);
        Assert.False(result.IsCollected); Assert.Equal(2, commands.Calls);
    }

    [Fact]
    public void Receipt_parser_preserves_unknown_and_does_not_resolve_xml_entities()
    {
        Assert.Equal((null, null), MacSecurityFacts.Receipt(new(1, "")));
        Assert.Equal((null, null), MacSecurityFacts.Receipt(new(0, "not a plist")));
        var receipt = "<plist><dict><key>pkg-version</key><string>5300.1</string><key>install-time</key><integer>0</integer></dict></plist>";
        Assert.Equal(("5300.1", "1970-01-01T00:00:00Z"), MacSecurityFacts.Receipt(new(0, receipt)));
        Assert.Equal((null, "1970-01-01T00:00:00Z"), MacSecurityFacts.Receipt(new(0, receipt.Replace("5300.1", "unexpected"))));
        Assert.Equal((null, null), MacSecurityFacts.Receipt(new(0, "<!DOCTYPE plist [<!ENTITY secret SYSTEM 'file:///etc/passwd'>]><plist><dict><key>pkg-version</key><string>&secret;</string></dict></plist>")));
    }

    [Fact]
    public void Read_commands_and_sanitized_diagnostics_cannot_become_mutations_or_raw_error_output()
    {
        Assert.True(MacCommands.IsAllowed("/usr/sbin/sysadminctl", ["-screenLock", "status"]));
        Assert.False(MacCommands.IsAllowed("/usr/sbin/sysadminctl", ["-screenLock", "off"]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/pmset", ["-a", "displaysleep", "0"]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/sudo", ["-n", "-u", "#501", "/bin/sh"]));
        Assert.True(MacCommands.IsConsoleReadAllowed("/usr/sbin/sysadminctl", ["-screenLock", "status"]));
        Assert.False(MacCommands.IsConsoleReadAllowed("/usr/sbin/sysadminctl", ["-screenLock", "off"]));
        Assert.False(MacCommands.IsConsoleReadAllowed("/usr/sbin/sysadminctl", ["-screenLock\nstatus"]));
        Assert.Equal("screenLock delay is immediate", MacSecurityFacts.LockOutput("2026-01-01 sysadminctl[123:456] screenLock delay is immediate"));
        Assert.Equal("screenLock is off", MacSecurityFacts.LockOutput("2026-10-23 21:20:39.212 sysadminctl[84034:43567004] screenLock is off"));
        Assert.Equal("", MacSecurityFacts.LockOutput("screenLock is off\nsecret-marker"));
        Assert.Equal("", MacSecurityFacts.LockOutput("name=private-user\nPassword is required!"));
    }

    [Theory]
    [InlineData("501", false, true)]
    [InlineData("0", false, true)]
    [InlineData("0", true, false)]
    public void Console_user_reads_drop_root_privileges_and_reject_a_console_switch(string processUid, bool switchUser, bool collected)
    {
        var commands = new ConsoleReads(processUid, switchUser);
        var result = MacSecurityFacts.ScreenLock(commands, TestContext.Current.CancellationToken);
        Assert.Equal(collected, result.IsCollected);
        Assert.Equal(processUid == "0" ? 2 : 0, commands.TargetedReads);
        if (collected)
        {
            Assert.True(result.Evidence!["passwordRequired"]!.GetValue<bool>());
            Assert.Equal(600, result.Evidence["maxDisplayIdleSeconds"]!.GetValue<int>());
            Assert.DoesNotContain("501", result.Evidence.ToJsonString());
        }
    }

    private sealed class ConsoleReads(string processUid, bool switchUser) : IMacCommands
    {
        private int _consoleReads;
        public int TargetedReads { get; private set; }
        public MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments) => executable switch
        {
            "/usr/bin/id" => new(0, processUid),
            "/usr/bin/stat" => new(0, ++_consoleReads > 1 && switchUser ? "502" : "501"),
            "/usr/sbin/sysadminctl" => new(0, "screenLock delay is immediate"),
            "/usr/bin/pmset" => new(0, "AC Power:\n displaysleep 10"),
            "/usr/bin/defaults" => new(1, ""),
            _ => throw new InvalidOperationException("Unexpected command"),
        };
        public MacCommandResult RunAsConsoleUser(int uid, string executable, CancellationToken cancellation, params string[] arguments)
        {
            Assert.Equal(501, uid); TargetedReads++;
            Assert.True(MacCommands.IsConsoleReadAllowed(executable, arguments));
            return Run(executable, cancellation, arguments);
        }
    }

    private sealed class DifferentConsole : IMacCommands
    {
        public int Calls { get; private set; }
        public MacCommandResult Run(string executable, CancellationToken cancellation, params string[] arguments)
        { Calls++; return new(0, executable == "/usr/bin/id" ? "501" : "502"); }
    }
}
