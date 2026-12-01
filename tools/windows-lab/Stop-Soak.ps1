#Requires -Version 5.1
#Requires -RunAsAdministrator
# Preserve evidence. Cleanup remains the ownership-checked extended-lab scenario, run after exporting results.
param([Parameter(Mandatory)][string]$Directory,[switch]$Abort)
$ErrorActionPreference='Stop'
$plan=Get-Content (Join-Path $Directory 'plan.json') -Raw|ConvertFrom-Json
if($plan.marker -ne 'SikkerheitSoak-v1' -or $plan.taskName -notmatch '^Sikkerheit-Soak-[a-f0-9]{32}$'){throw 'Invalid soak ownership'}
if(-not $Abort -and -not (Test-Path (Join-Path $Directory 'elapsed.json'))){throw 'Seven days not complete; use Abort to stop explicitly'}
$task=Get-ScheduledTask -TaskName $plan.taskName -ErrorAction SilentlyContinue
if($task){
    if($task.State -eq 'Running'){Stop-ScheduledTask -TaskName $plan.taskName}
    Unregister-ScheduledTask -TaskName $plan.taskName -Confirm:$false
}
[ordered]@{status=$(if($Abort){'aborted'}else{'observer_stopped_awaiting_verification'});utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content (Join-Path $Directory 'stopped.json') -Encoding UTF8
Write-Output 'Observer removed; service and evidence preserved. Export evidence before owned-lab cleanup.'
