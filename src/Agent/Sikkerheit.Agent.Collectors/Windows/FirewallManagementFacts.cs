using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal static class FirewallManagementFacts
{
    // Read ActiveStore once per type. Keep one slot per selected rule. Missing and duplicate
    // IDs cannot establish an unambiguous join. Avoid creating PowerShell pipelines per rule.
    internal const string Script = """
        $ErrorActionPreference='Stop'
        $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow | Select-Object -First 2001)
        $complete=$rules.Count -le 2000
        if(!$complete){ $rules=$rules[0..1999] }
        $byId=@{}
        foreach($r in $rules){
            $key=[string]$r.InstanceID
            if([string]::IsNullOrWhiteSpace($key)){ continue }
            if($byId.ContainsKey($key)){ $byId[$key]=$null }
            else { $byId[$key]=@{port=$null;address=$null} }
        }
        if($byId.Count){
            foreach($f in (Get-NetFirewallPortFilter -PolicyStore ActiveStore -All)){
                $key=[string]$f.InstanceID; $slot=$byId[$key]
                if($null -eq $slot){ continue }
                if($null -ne $slot.port){ $byId[$key]=$null } else { $slot.port=$f }
            }
            foreach($f in (Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All)){
                $key=[string]$f.InstanceID; $slot=$byId[$key]
                if($null -eq $slot){ continue }
                if($null -ne $slot.address){ $byId[$key]=$null } else { $slot.address=$f }
            }
        }
        $rows=@(foreach($r in $rules){
            try {
                $slot=$byId[[string]$r.InstanceID]
                if($null -eq $slot -or $null -eq $slot.port -or $null -eq $slot.address -or $null -eq $r.Profile){throw 'incomplete rule'}
                $ports=@($slot.port.LocalPort); $addresses=@($slot.address.RemoteAddress)
                $fits=$ports.Count -le 128 -and $addresses.Count -le 128
                if($ports.Count -gt 128){ $ports=$ports[0..127] }
                if($addresses.Count -gt 128){ $addresses=$addresses[0..127] }
                [ordered]@{profiles=[int]$r.Profile;protocol=[string]$slot.port.Protocol
                    ports=$ports;addresses=$addresses;filtersComplete=$fits}
            } catch {
                [ordered]@{profiles=-1;protocol='unknown';ports=@();addresses=@();filtersComplete=$false}
            }
        })
        [ordered]@{complete=$complete;rules=$rows} | ConvertTo-Json -Depth 5 -Compress
        """;

    public static JsonObject Read()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
                     Convert.ToBase64String(Encoding.Unicode.GetBytes(Script)) }) start.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = start };
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            process.Start();
            var output = ReadBounded(process.StandardOutput, deadline.Token, process);
            var error = ReadBounded(process.StandardError, deadline.Token, process);
            Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token))
                .WaitAsync(deadline.Token).GetAwaiter().GetResult();
            if (process.ExitCode != 0) throw new CollectorException(ReasonCodes.TemporaryError, "Firewall query failed");
            using var json = JsonDocument.Parse(output.Result);
            return FirewallManagementEvidence.Summarize(json.RootElement);
        }
        catch (OperationCanceledException) { throw new CollectorException(ReasonCodes.CollectorTimeout, "Firewall query timed out"); }
        finally { Stop(process); }
    }

    private static void Stop(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
    }

    private static async Task<string> ReadBounded(StreamReader reader, CancellationToken ct, Process process)
    {
        var text = new StringBuilder(); var buffer = new char[4096]; int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) != 0)
        {
            if (text.Length + count > 512 * 1024)
            {
                // Without a reader, a writer blocked on a full pipe would consume the entire deadline.
                Stop(process);
                throw new CollectorException(ReasonCodes.Unsupported, "Firewall output limit exceeded");
            }
            text.Append(buffer, 0, count);
        }
        return text.ToString();
    }
}
