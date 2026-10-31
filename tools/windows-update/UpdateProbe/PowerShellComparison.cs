using System.Diagnostics;
using System.Text;
using Sikkerheit.Agent.Collectors.Updates;
using Sikkerheit.Agent.Windows;

internal static class PowerShellComparison
{
    // Independent direct PowerShell COM access, under the same bounded process supervisor.
    public static int Run()
    {
        if (!OperatingSystem.IsWindows()) return 2;
        const string code = """
            $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
            [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
            $session=New-Object -ComObject Microsoft.Update.Session
            $session.ClientApplicationID='Sikkerheit.UpdateComparison'
            $search=$session.CreateUpdateSearcher()
            $search.Online=$false; $search.CanAutomaticallyUpgradeService=$false
            $search.ServerSelection=0; $search.IncludePotentiallySupersededUpdates=$false
            $criteria="IsInstalled=0 and IsHidden=0 and Type='Software' and DeploymentAction='Installation'"
            $status='failed'; $errorCode=$null; $items=@(); $count=$null; $warnings=0; $complete=$false
            try {
              $result=$search.Search($criteria); $count=$result.Updates.Count; $warnings=$result.Warnings.Count
              $status=switch([int]$result.ResultCode){2{'succeeded'} 3{'succeeded_with_errors'} 5{'aborted'} default{'failed'}}
              for($index=0; $index -lt [Math]::Min($count,200); $index++) {
                $u=$result.Updates.Item($index)
                if($u.IsInstalled -or $u.IsHidden -or [int]$u.Type -ne 1){throw 'unexpected_update'}
                $kbs=@(); for($k=0;$k -lt $u.KBArticleIDs.Count;$k++){$kbs+= [string]$u.KBArticleIDs.Item($k)}
                $severity=([string]$u.MsrcSeverity).ToLowerInvariant()
                if($severity -notin @('critical','important','moderate','low')){$severity='unrated'}
                $behavior=switch([int]$u.InstallationBehavior.RebootBehavior){0{'never'} 1{'always'} 2{'can_request'} default{'unknown'}}
                $items+=@{updateId=$u.Identity.UpdateID;revision=[int]$u.Identity.RevisionNumber;title=$u.Title;kbArticleIds=@($kbs);
                  severity=$severity;classifications=@('other');downloaded=[bool]$u.IsDownloaded;optional=[bool]$u.BrowseOnly;rebootBehavior=$behavior}
              }
              $complete=$status -eq 'succeeded' -and $warnings -eq 0 -and $count -le 200
            } catch {$status='failed';$items=@();$errorCode='wua_metadata_unavailable'}
            $reboot=$null;try{$reboot=[bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired}catch{}
            @{schemaVersion='sikkerheit-windows-update-diagnostic-v1';capturedAt=[DateTime]::UtcNow.ToString('o');mode='cached';
              sourceSelection='default_configured_service';searchCriteria=$criteria;searchStatus=$status;searchComplete=[bool]$complete;
              metadataComplete=($status -in @('succeeded','succeeded_with_errors') -and $items.Count -eq [Math]::Min($count,200));
              sourceFreshnessVerified=$false;assessmentStatus='unknown';reportedUpdateCount=$count;inspectedUpdateCount=$items.Count;
              inspectedSecurityUpdateCount=0;inspectedCriticalUpdateCount=0;inspectedOptionalUpdateCount=0;warningCount=$warnings;
              truncated=($null -ne $count -and $count -gt 200);rebootRequired=$reboot;lastAutomaticSearchSuccessAt=$null;
              wsusConfigured=$null;errorCode=$errorCode;updates=@($items);limitations=@()} | ConvertTo-Json -Depth 8 -Compress
            """;
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe"));
        foreach (var value in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(code)) })
            start.ArgumentList.Add(value);
        var report = UpdateDiagnosticsCommand.RunIsolated(start, false, TimeSpan.FromSeconds(60));
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(report, UpdateDiagnostics.JsonOptions));
        return UpdateDiagnosticsCommand.ExitCode(report);
    }
}
