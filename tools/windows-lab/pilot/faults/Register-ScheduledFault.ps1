#Requires -Version 5.1
#Requires -RunAsAdministrator
# Registers a one-shot SYSTEM task for a fault worker at a given local time, plus a dead-man watchdog. Does not wait.
param([Parameter(Mandatory=$true)][string]$Worker,[Parameter(Mandatory=$true)][string]$Watchdog,[Parameter(Mandatory=$true)][string]$Name,
      [Parameter(Mandatory=$true)][datetime]$At,[int]$WatchdogAfterMinutes=70,[int]$TimeoutMinutes=150)
$ErrorActionPreference='Stop'
if($Name -notmatch '^[A-Za-z0-9-]+$'){throw 'Invalid name'}
$out='C:\ProgramData\SikkerheitLabAccess\optiplex-faults-'+$Name+'-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
New-Item -ItemType Directory -Path $out|Out-Null
& icacls.exe $out /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$ps="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$wdir=Join-Path $out 'watchdog'; New-Item -ItemType Directory -Path $wdir|Out-Null
Copy-Item (Resolve-Path $Worker).Path (Join-Path $out 'worker.ps1'); Copy-Item (Resolve-Path $Watchdog).Path (Join-Path $wdir 'worker.ps1')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DeleteExpiredTaskAfter (New-TimeSpan -Hours 24)
$main=New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $out 'worker.ps1')+'" -OutDir "'+$out+'"')
$dog=New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $wdir 'worker.ps1')+'" -OutDir "'+$wdir+'"')
$t1=New-ScheduledTaskTrigger -Once -At $At; $t1.EndBoundary=$At.AddHours(2).ToString('s')
$t2=New-ScheduledTaskTrigger -Once -At $At.AddMinutes($WatchdogAfterMinutes); $t2.EndBoundary=$At.AddHours(3).ToString('s')
Register-ScheduledTask -TaskName ('Sikkerheit-Fault-'+$Name) -Action $main -Trigger $t1 -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
Register-ScheduledTask -TaskName ('Sikkerheit-Fault-'+$Name+'-Watchdog') -Action $dog -Trigger $t2 -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
"directory=$out"
Get-ScheduledTask -TaskName ('Sikkerheit-Fault-'+$Name+'*')|Get-ScheduledTaskInfo|Select TaskName,NextRunTime|Format-Table -AutoSize|Out-String
