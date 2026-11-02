#Requires -Version 5.1
#Requires -RunAsAdministrator
# Runs one worker script as SYSTEM in a protected folder under SikkerheitLabAccess, waits, prints its result.json.
# Owner-authorized fault scenarios on the lab OPTIPLEX7040 only. The task is removed afterwards.
param([Parameter(Mandatory=$true)][string]$Worker,[Parameter(Mandatory=$true)][string]$Name,[int]$TimeoutMinutes=15)
$ErrorActionPreference='Stop'
if($Name -notmatch '^[A-Za-z0-9-]+$'){throw 'Invalid name'}
$workerFull=(Resolve-Path $Worker).Path
$out='C:\ProgramData\SikkerheitLabAccess\optiplex-faults-'+$Name+'-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
New-Item -ItemType Directory -Path $out|Out-Null
& icacls.exe $out /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Copy-Item $workerFull (Join-Path $out 'worker.ps1')
$task='Sikkerheit-Fault-'+[Guid]::NewGuid().ToString('N')
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $out 'worker.ps1')+'" -OutDir "'+$out+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
    Register-ScheduledTask -TaskName $task -Action $action -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
    Start-ScheduledTask -TaskName $task
    $deadline=(Get-Date).AddMinutes($TimeoutMinutes+1)
    do { Start-Sleep -Seconds 2; $t=Get-ScheduledTask -TaskName $task; $i=Get-ScheduledTaskInfo -TaskName $task
         if((Get-Date) -gt $deadline){throw 'Timed out; logs preserved in '+$out}
    } while($t.State -eq 'Running' -or $i.LastRunTime.Year -lt 2026)
    "directory=$out taskExitCode=$($i.LastTaskResult)"
    if(Test-Path (Join-Path $out 'result.json')){Get-Content (Join-Path $out 'result.json') -Raw}
} finally {
    $t=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    if($t -and $t.State -ne 'Running'){Unregister-ScheduledTask -TaskName $task -Confirm:$false}
}
