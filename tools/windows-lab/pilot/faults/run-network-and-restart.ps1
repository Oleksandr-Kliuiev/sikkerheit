# Scenarios network_recovery + process_restart on the installed agent, combined around its natural daily scan.
# Blocks the agent's outbound traffic with a named Windows Firewall rule, waits for the scan to be queued locally,
# restarts the service while the batch is queued, lifts the block and waits for delivery. Always removes the rule.
param([Parameter(Mandatory=$true)][string]$OutDir, [int]$WaitScanMinutes = 55, [int]$WaitDrainMinutes = 60)
$ErrorActionPreference = 'Stop'
. 'C:\Users\brukar\faults\Fault.Common.ps1'
Initialize-FaultSqlite $OutDir
$rule = 'Sikkerheit-Fault-Block-Agent'
$exe = 'C:\Program Files\Sikkerheit\Agent\Sikkerheit.Agent.exe'
$log = New-Object System.Collections.Generic.List[object]
function Note([string]$what, $data = $null) { $log.Add([ordered]@{ at = [DateTime]::UtcNow.ToString('o'); event = $what; data = $data }); $log | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutDir 'events.json') -Encoding UTF8 }
$result = [ordered]@{ scenarios = @('network_recovery', 'process_restart'); passed = $false }
try {
    $before = Get-AgentState; Note 'state_before' $before
    if ($before.queueRows -ne 0) { throw 'Queue not empty before the test' }
    & netsh.exe advfirewall firewall delete rule name=$rule 2>$null | Out-Null
    & netsh.exe advfirewall firewall add rule name=$rule dir=out action=block program="$exe" enable=yes profile=any | Out-Null
    Note 'firewall_block_added'
    $deadline = (Get-Date).AddMinutes($WaitScanMinutes); $queued = $null
    while ((Get-Date) -lt $deadline) {
        $s = Get-AgentState
        if ($s.queueRows -ge 1) { $queued = $s; break }
        Start-Sleep -Seconds 15
    }
    if (-not $queued) { throw 'No batch was queued while the network was blocked' }
    Note 'state_queued_blocked' $queued
    $result.queuedBodies = $queued.queueBodies
    # process_restart with queued bytes (network still blocked)
    $oldPid = $queued.servicePid
    Restart-Service -Name $script:ServiceName -Force
    $healthy = Wait-AgentHealthy 180 $oldPid
    $afterRestart = Get-AgentState; Note 'state_after_restart' $afterRestart
    $result.processRestart = [ordered]@{
        healthyAfter = $healthy; pidChanged = ($afterRestart.servicePid -ne $oldPid)
        identityBeforeSha256 = $queued.identitySha256; identityAfterSha256 = $afterRestart.identitySha256
        queueBeforeSha256 = $queued.queueSha256; queueAfterSha256 = $afterRestart.queueSha256
        bodiesIdentical = (($queued.queueBodies | ConvertTo-Json -Depth 4) -eq ($afterRestart.queueBodies | ConvertTo-Json -Depth 4)) }
    # network recovery: lift the block, wait for delivery
    & netsh.exe advfirewall firewall delete rule name=$rule | Out-Null
    Note 'firewall_block_removed'
    $drainBy = (Get-Date).AddMinutes($WaitDrainMinutes); $signalled = $false; $drained = $null
    while ((Get-Date) -lt $drainBy) {
        $s = Get-AgentState
        if ($s.queueRows -eq 0) { $drained = $s; break }
        if (-not $signalled -or ((Get-Date).Minute % 10 -eq 0)) { & $exe --verify-now | Out-Null; $signalled = $true }
        Start-Sleep -Seconds 20
    }
    Note 'state_after_recovery' $drained
    $result.networkRecovery = [ordered]@{ drained = [bool]$drained; remainingQueueCount = if ($drained) { $drained.queueRows } else { -1 } }
    $result.passed = [bool]($healthy -and $result.processRestart.bodiesIdentical -and $drained)
} catch {
    Note 'error' $_.Exception.Message
    $result.error = $_.Exception.Message
} finally {
    & netsh.exe advfirewall firewall delete rule name=$rule 2>$null | Out-Null
    $left = (& netsh.exe advfirewall firewall show rule name=$rule 2>&1) -join ' '
    $result.firewallRuleRemoved = ($left -match 'No rules|Ingen regler|Finner ikke')
    Note 'finished' $result
    $result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $OutDir 'result.json') -Encoding UTF8
}
