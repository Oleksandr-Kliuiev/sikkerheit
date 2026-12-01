#Requires -Version 5.1
# Read-only observer: never edits agent state, schedule, clock, queue or service configuration.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
. (Join-Path $PSScriptRoot 'MsiLab.Common.ps1')
. (Join-Path $PSScriptRoot 'ExtendedLab.Common.ps1')
$plan=Get-Content (Join-Path $Directory 'plan.json') -Raw|ConvertFrom-Json
if($plan.marker -ne 'SikkerheitSoak-v1'){throw 'Invalid soak ownership'}
$script:Install=Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
$script:Data=Join-Path $env:ProgramData 'Sikkerheit\Agent'
Initialize-LabSqlite $plan.sqliteLibrary
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SoakClock { [DllImport("kernel32")] public static extern ulong GetTickCount64(); }
'@
$configuration=$null
$sample=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');error=$null}
try {
    $snapshot=Read-ExtendedSnapshot
    $process=Get-Process -Id $snapshot.pid
    $configuration=[MsiLabSqlite]::Execute("$script:Data\agent.db","SELECT value FROM kv WHERE key='configuration'")|ConvertFrom-Json
    $sample.snapshot=$snapshot
    $sample.tickMilliseconds=[SoakClock]::GetTickCount64()
    $sample.workingSetBytes=$process.WorkingSet64
    $sample.privateBytes=$process.PrivateMemorySize64
    $sample.handles=$process.HandleCount
    $sample.cpuSeconds=$process.TotalProcessorTime.TotalSeconds
    $sample.agentSha256=(Get-FileHash "$script:Install\Sikkerheit.Agent.dll").Hash.ToLowerInvariant()
    $hasher=[Security.Cryptography.SHA256]::Create()
    try{$sample.configurationSha256=([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes(($configuration|ConvertTo-Json -Depth 8 -Compress))))).Replace('-','').ToLowerInvariant()}finally{$hasher.Dispose()}
} catch {$sample.error=$_.Exception.GetType().Name}
$sample.configuration=if($configuration){[ordered]@{scanIntervalHours=$configuration.scanIntervalHours;maxBufferDays=$configuration.maxBufferDays;maxBufferBytes=$configuration.maxBufferBytes}}else{$null}
$journal=Join-Path $Directory 'samples.jsonl'
$previous='0'*64
if(Test-Path $journal){$last=Get-Content $journal -Tail 1|ConvertFrom-Json;$previous=$last.sha256}
$payload=$sample|ConvertTo-Json -Depth 12 -Compress
$hasher=[Security.Cryptography.SHA256]::Create()
try{$digest=([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($previous+"`n"+$payload)))).Replace('-','').ToLowerInvariant()}finally{$hasher.Dispose()}
$entry=[ordered]@{previous=$previous;sha256=$digest;payload=$payload}|ConvertTo-Json -Compress
[IO.File]::AppendAllText($journal,$entry+"`n",(New-Object Text.UTF8Encoding $false))
$deadline=[DateTime]::Parse($plan.notBeforeUtc)
if([DateTime]::UtcNow -ge $deadline -and (@($snapshot.batches).Count -ge 7 -or [DateTime]::UtcNow -ge $deadline.AddDays(1))){
    # Completion is only ready for independent verification; no automatic PASS, uninstall or evidence destruction.
    [ordered]@{status='elapsed_awaiting_verification';observedAt=[DateTime]::UtcNow.ToString('o');lastSampleSha256=$digest}|ConvertTo-Json|Set-Content (Join-Path $Directory 'elapsed.json') -Encoding UTF8
    Disable-ScheduledTask -TaskName $plan.taskName|Out-Null
}
if($sample.error){exit 1}
