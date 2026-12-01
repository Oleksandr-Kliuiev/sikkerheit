#Requires -Version 5.1
#Requires -RunAsAdministrator
# Run the isolated native x64/ARM64 MSI lifecycle as SYSTEM. No signing exception is added to the RMM.
param([Parameter(Mandatory=$true)][string]$LabRoot, [switch]$RollbackOnly, [ValidatePattern('^\d+\.\d+\.\d+$')][string]$BaseVersion='0.3.3', [ValidatePattern('^\d+\.\d+\.\d+$')][string]$UpgradeVersion='0.3.4', [ValidateSet('arm64','x64')][string]$Architecture='arm64', [string]$ServerUrl='https://127.0.0.1:9')
$ErrorActionPreference = 'Stop'
$origin = $null
if (-not [Uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$origin) -or $origin.Scheme -ne 'https' -or
    $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') { throw 'HTTPS origin required' }
$ServerUrl = $origin.GetLeftPart([UriPartial]::Authority)
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$lab = (Resolve-Path -LiteralPath $LabRoot).Path.Replace("'", "''")
$test = (Join-Path $PSScriptRoot 'Test-MsiLifecycle.ps1').Replace("'", "''")
$id = [Guid]::NewGuid().ToString('N')
$output = Join-Path $PSScriptRoot ('msi-lifecycle-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + $id.Substring(0,8))
[void](New-Item -ItemType Directory -Path $output)
Set-LabAdminAcl $output -Directory
$quotedOutput = $output.Replace("'", "''")
$worker = Join-Path $output 'worker.ps1'
$body = "& '$test' -LabRoot '$lab' -OutputDirectory '$quotedOutput' -BaseVersion '$BaseVersion' -UpgradeVersion '$UpgradeVersion' -Architecture '$Architecture' -ServerUrl '$ServerUrl' *> '$quotedOutput\worker.log'"
if ($RollbackOnly) { $body = $body.Replace(' *> ', ' -RollbackOnly *> ') }
Set-Content -LiteralPath $worker -Value $body -Encoding UTF8
$name = 'Sikkerheit-Msi-Lifecycle-' + $id
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $worker + '"') -WorkingDirectory $output
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 8) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
    [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
    Start-ScheduledTask -TaskName $name
    $deadline = (Get-Date).AddMinutes(7)
    do {
        Start-Sleep -Seconds 1
        $info = Get-ScheduledTaskInfo -TaskName $name
        $task = Get-ScheduledTask -TaskName $name
        if ((Get-Date) -gt $deadline) { throw 'MSI test timed out; inspect Windows Installer before retrying' }
    } while ($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
    $file = Join-Path $output 'result.json'
    $result = if (Test-Path $file) { Get-Content $file -Raw | ConvertFrom-Json } else { $null }
    [ordered]@{directory=$output;taskExitCode=$info.LastTaskResult;serviceStillPresent=[bool](Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue);result=$result} | ConvertTo-Json -Depth 6
    if ($info.LastTaskResult -ne 0 -or -not $result.passed -or -not $result.cleanup) { throw "MSI test failed; logs in $output" }
} finally {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) {
        if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $name }
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}
