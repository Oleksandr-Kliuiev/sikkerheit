#Requires -Version 5.1
#Requires -RunAsAdministrator
# Run only the five Windows smoke tests as SYSTEM. No agent service/enrollment.
param([Parameter(Mandatory=$true)][string]$PublishedTests)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabSsh.Common.ps1')
$native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
if ($native -ne 'ARM64' -or $env:PROCESSOR_ARCHITECTURE -ne 'ARM64') { throw 'Native ARM64 Windows required' }
$exe = Join-Path $PublishedTests 'Sikkerheit.Agent.Tests.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Published test executable missing' }
$id = [Guid]::NewGuid().ToString('N')
$output = Join-Path $PSScriptRoot ('smoke-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + $id.Substring(0,8))
[void](New-Item -ItemType Directory -Path $output)
Set-LabAdminAcl $output -Directory
$worker = @'
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.User.Value -ne 'S-1-5-18') { throw 'SYSTEM required' }
$result = [ordered]@{startedAt=[DateTime]::UtcNow.ToString('o');account=$identity.Name;sid=$identity.User.Value;nativeArchitecture=$env:PROCESSOR_ARCHITECTURE;passed=$false;exitCode=$null}
try {
    & '__EXE__' -class Sikkerheit.Agent.Tests.WindowsSmokeTests -noColor -reporter verbose -result-xml '__OUTPUT__\smoke.xml' *> '__OUTPUT__\smoke.log'
    $result.exitCode = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0) { throw 'Native smoke failed; inspect smoke.log' }
    $result.passed = $true
}
finally {
    $result.finishedAt = [DateTime]::UtcNow.ToString('o')
    $result | ConvertTo-Json | Set-Content -LiteralPath '__OUTPUT__\result.json' -Encoding UTF8
}
'@
$worker = $worker.Replace('__EXE__', $exe.Replace("'", "''")).Replace('__OUTPUT__', $output.Replace("'", "''"))
$workerFile = Join-Path $output 'worker.ps1'
Set-Content -LiteralPath $workerFile -Value $worker -Encoding UTF8
$name = 'Sikkerheit-Native-Smoke-' + $id
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $workerFile + '"') -WorkingDirectory $output
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
try {
    [void](Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User SYSTEM -RunLevel Highest)
    Start-ScheduledTask -TaskName $name
    $deadline = (Get-Date).AddMinutes(3)
    do {
        Start-Sleep -Seconds 1
        $info = Get-ScheduledTaskInfo -TaskName $name
        $task = Get-ScheduledTask -TaskName $name
        if ((Get-Date) -gt $deadline) { Stop-ScheduledTask -TaskName $name; throw 'Native smoke timed out' }
    } while ($task.State -eq 'Running' -or $info.LastRunTime.Year -lt 2026)
    if ($info.LastTaskResult -ne 0) { throw "Smoke task failed: $($info.LastTaskResult); logs in $output" }
    $result = Get-Content -LiteralPath (Join-Path $output 'result.json') -Raw | ConvertFrom-Json
    if (-not $result.passed) { throw 'Native smoke did not pass' }
    [ordered]@{directory=$output;taskExitCode=$info.LastTaskResult;result=$result}|ConvertTo-Json -Depth 4
}
finally {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) {
        if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $name }
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}
