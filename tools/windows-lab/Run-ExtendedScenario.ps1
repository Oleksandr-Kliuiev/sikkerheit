#Requires -Version 5.1
#Requires -RunAsAdministrator
# Controller for owner-authorized tests in a disposable ARM64 VM. No production secrets.
param([Parameter(Mandatory=$true)][string]$LabRoot,[Parameter(Mandatory=$true)][string]$Scenario)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$root=(Resolve-Path $LabRoot).Path
if($root -notlike 'C:\ProgramData\SikkerheitLabAccess\*'){throw 'Protected lab root required'}
if($Scenario -notmatch '^[A-Za-z]+$'){throw 'Invalid scenario name'}
$id=[Guid]::NewGuid().ToString('N')
$name='Sikkerheit-Extended-'+$id
$output=Join-Path $root ($Scenario+'-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $output|Out-Null
Set-LabAdminAcl $output -Directory
$worker=Join-Path $output 'worker.ps1'
$test=(Join-Path $PSScriptRoot 'Test-ExtendedScenario.ps1').Replace("'","''")
Set-Content $worker ("& '$test' -LabRoot '"+$root.Replace("'","''")+"' -Scenario '$Scenario' -OutputDirectory '"+$output.Replace("'","''")+"' *> '"+$output.Replace("'","''")+"\worker.log'") -Encoding UTF8
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$worker+'"')
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 12) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
    Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest|Out-Null
    Start-ScheduledTask -TaskName $name
    $deadline=(Get-Date).AddMinutes(11)
    do {
        Start-Sleep -Seconds 1
        $task=Get-ScheduledTask -TaskName $name
        $info=Get-ScheduledTaskInfo -TaskName $name
        if((Get-Date) -gt $deadline){throw 'Scenario timed out; preserve logs and inspect the VM'}
    }while($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
    $result=Get-Content (Join-Path $output 'result.json') -Raw|ConvertFrom-Json
    [ordered]@{directory=$output;taskExitCode=$info.LastTaskResult;result=$result}|ConvertTo-Json -Depth 9
    if($info.LastTaskResult -ne 0 -or -not $result.passed){throw 'Scenario failed; inspect preserved logs'}
} finally {
    $task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if($task -and $task.State -ne 'Running'){Unregister-ScheduledTask -TaskName $name -Confirm:$false}
}
