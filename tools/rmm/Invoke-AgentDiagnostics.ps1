#Requires -Version 5.1
<# Read-only operator diagnostics. Online search requires an explicit per-run switch. #>
[CmdletBinding()]
param(
    [ValidateSet('Software','UpdatesCached','UpdatesOnline')][string]$Diagnostic='Software',
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$ApprovedVersion,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ApprovedAgentSha256,
    [switch]$AllowOnlineSearch
)
$ErrorActionPreference='Stop'
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') { throw 'system_windows_required' }
    if ($Diagnostic -eq 'UpdatesOnline' -and -not $AllowOnlineSearch) { throw 'online_search_not_authorized' }
    $programFiles=if($env:ProgramW6432){$env:ProgramW6432}else{$env:ProgramFiles}
    $agent=Join-Path $programFiles 'Sikkerheit\Agent\Sikkerheit.Agent.exe'
    $dll=Join-Path (Split-Path $agent) 'Sikkerheit.Agent.dll'
    if ((Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ApprovedAgentSha256.ToLowerInvariant() -or
        [Diagnostics.FileVersionInfo]::GetVersionInfo($dll).FileVersion -cne ($ApprovedVersion+'.0')) { throw 'installed_candidate_mismatch' }
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$agent
    $start.Arguments=switch($Diagnostic){
        'Software' {'--diagnose-software'}
        'UpdatesCached' {'--diagnose-updates --cached'}
        'UpdatesOnline' {'--diagnose-updates --online'}
    }
    $start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
    # The command's own bounded diagnostic output goes directly to the operator.
    # No enrollment secret is needed by the child diagnostic process.
    foreach($name in @($start.EnvironmentVariables.Keys)) {
        if($name -like 'SIKKERHEIT_*' -or $name -like 'DOTNET_*' -or $name -like 'CORECLR_*' -or $name -like 'COMPLUS_*') {
            $start.EnvironmentVariables.Remove($name)
        }
    }
    $process=[Diagnostics.Process]::Start($start)
    try {
        $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
        if(-not $process.WaitForExit(135000)) {
            # The process handle remains held while taskkill terminates only our own tree.
            & ($env:SystemRoot+'\System32\taskkill.exe') /PID $process.Id /T /F *> $null
            if(-not $process.WaitForExit(5000)){throw 'diagnostic_exit_unconfirmed'}
            throw 'diagnostic_timeout'
        }
        $text=$stdout.GetAwaiter().GetResult();$errors=$stderr.GetAwaiter().GetResult()
        if($text.Length -gt 2*1024*1024 -or $errors.Length -gt 2*1024*1024){throw 'diagnostic_output_limit'}
        Write-Output $text
        exit $process.ExitCode
    } finally { $process.Dispose() }
} catch {
    # Do not print exception messages: they can contain local paths or environment values.
    Write-Output 'SIKKERHEIT-DIAGNOSTIC result=refused reason=diagnostic_prerequisite_or_execution_failed'
    exit 2
}
