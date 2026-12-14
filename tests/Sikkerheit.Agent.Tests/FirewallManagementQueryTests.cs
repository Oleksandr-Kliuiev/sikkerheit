using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class FirewallManagementQueryTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    // Shadow every NetSecurity command. An accidental per-rule query or policy store change fails the test.
    private const string Fixtures = """
        $ErrorActionPreference='Stop'
        $calls=@{rules=0;ports=0;addresses=0}
        function Get-NetFirewallRule([string]$PolicyStore,[string]$Enabled,[string]$Direction,[string]$Action){
            if("$PolicyStore/$Enabled/$Direction/$Action" -ne 'ActiveStore/True/Inbound/Allow'){throw 'rule selection'}
            $calls.rules++
            foreach($key in $keys){ [pscustomobject]@{InstanceID=$key;Profile=4} }
        }
        function Get-NetFirewallPortFilter([string]$PolicyStore,[switch]$All){
            if(!$All -or $PolicyStore -ne 'ActiveStore'){throw 'port selection'}
            $calls.ports++
            foreach($key in $portKeys){
                $values=if($key -eq 'large'){1..129 | ForEach-Object {[string]$_}}else{'445'}
                [pscustomobject]@{InstanceID=$key;Protocol='TCP';LocalPort=$values}
            }
        }
        function Get-NetFirewallAddressFilter([string]$PolicyStore,[switch]$All){
            if(!$All -or $PolicyStore -ne 'ActiveStore'){throw 'address selection'}
            $calls.addresses++
            foreach($key in $addressKeys){
                [pscustomobject]@{InstanceID=$key;RemoteAddress='Any'}
            }
        }
        """;

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows PowerShell 5.1 only")]
    [SupportedOSPlatform("windows")]
    public async Task Empty_store_needs_no_filter_queries()
    {
        var snapshot = await Snapshot("$keys=@()", 0);
        Assert.True(snapshot.GetProperty("complete").GetBoolean());
        Assert.Empty(snapshot.GetProperty("rules").EnumerateArray());
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows PowerShell 5.1 only")]
    [SupportedOSPlatform("windows")]
    public async Task Missing_ambiguous_or_truncated_filters_are_unresolved_and_never_inherit_other_rules()
    {
        var snapshot = await Snapshot("""
            $keys=@('ok','missing-port','missing-address','dup-port','dup-address','dup-rule','dup-rule','','large')
            $portKeys=@('other','OK','dup-address','missing-address','dup-port','dup-port','dup-rule','large')
            $addressKeys=@('large','dup-address','dup-port','dup-address','ok','other','dup-rule','missing-port')
            """, 1);
        var rows = snapshot.GetProperty("rules");
        Assert.Equal(9, rows.GetArrayLength());
        Assert.Equal(128, rows[8].GetProperty("ports").GetArrayLength());
        var evidence = FirewallManagementEvidence.Summarize(snapshot);
        Assert.Equal(1, evidence["broadManagementAllowCount"]!.GetValue<int>());
        Assert.Equal(8, evidence["unresolvedRuleCount"]!.GetValue<int>());
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows PowerShell 5.1 only")]
    [SupportedOSPlatform("windows")]
    public async Task Large_store_uses_one_query_per_type_and_marks_the_rule_limit()
    {
        var snapshot = await Snapshot("$keys=1..2001; $portKeys=1..5000; $addressKeys=5000..1", 1);
        var evidence = FirewallManagementEvidence.Summarize(snapshot);
        Assert.False(evidence["complete"]!.GetValue<bool>());
        Assert.Equal(2000, evidence["rulesInspected"]!.GetValue<int>());
        Assert.Equal(2000, evidence["broadManagementAllowCount"]!.GetValue<int>());
        Assert.Equal(0, evidence["unresolvedRuleCount"]!.GetValue<int>());
    }

    [SupportedOSPlatform("windows")]
    private static async Task<JsonElement> Snapshot(string setup, int batches)
    {
        var command = Fixtures + "\n" + setup + "\n" + FirewallManagementFacts.Script + "\n" +
            $"if($calls.rules -ne 1 -or $calls.ports -ne {batches} -or $calls.addresses -ne {batches}){{exit 17}}";
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            ArgumentList = { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(command)) }
        };
        using var process = Process.Start(start)!;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(40));
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
            // EncodedCommand sends progress as CLIXML. Keep it away from a parent PowerShell test runner.
            var diagnostics = process.StandardError.ReadToEndAsync(deadline.Token);
            await process.WaitForExitAsync(deadline.Token);
            Assert.True(process.ExitCode == 0, await diagnostics);
            return JsonSerializer.Deserialize<JsonElement>(await output);
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }
}
