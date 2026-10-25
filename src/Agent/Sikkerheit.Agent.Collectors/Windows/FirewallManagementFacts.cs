using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal static class FirewallManagementFacts
{
    // Windows inbox PowerShell/NetSecurity only. Fixed reads, no shell interpolation or policy writes.
    private const string Script = """
        $ErrorActionPreference='Stop'
        $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow | Select-Object -First 2001)
        $complete=$rules.Count -le 2000
        $rows=@(foreach($r in ($rules | Select-Object -First 2000)) {
            try {
                $p=@($r | Get-NetFirewallPortFilter)
                $a=@($r | Get-NetFirewallAddressFilter)
                if($p.Count -ne 1 -or $a.Count -ne 1){throw 'filter cardinality'}
                $ports=@($p[0].LocalPort); $addresses=@($a[0].RemoteAddress)
                [ordered]@{profiles=[int]$r.Profile;protocol=[string]$p[0].Protocol
                    ports=@($ports | Select-Object -First 128);addresses=@($addresses | Select-Object -First 128)
                    filtersComplete=($ports.Count -le 128 -and $addresses.Count -le 128)}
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
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            process.Start();
            var output = ReadBounded(process.StandardOutput, deadline.Token);
            var error = ReadBounded(process.StandardError, deadline.Token);
            Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token)).GetAwaiter().GetResult();
            if (process.ExitCode != 0) throw new CollectorException(ReasonCodes.TemporaryError, "Firewall query failed");
            using var json = JsonDocument.Parse(output.Result);
            return FirewallManagementEvidence.Summarize(json.RootElement);
        }
        catch (OperationCanceledException) { throw new CollectorException(ReasonCodes.CollectorTimeout, "Firewall query timed out"); }
        finally
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
        }
    }

    private static async Task<string> ReadBounded(StreamReader reader, CancellationToken ct)
    {
        var text = new StringBuilder(); var buffer = new char[4096]; int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) != 0)
        {
            if (text.Length + count > 512 * 1024) throw new CollectorException(ReasonCodes.Unsupported, "Firewall output limit exceeded");
            text.Append(buffer, 0, count);
        }
        return text.ToString();
    }
}
