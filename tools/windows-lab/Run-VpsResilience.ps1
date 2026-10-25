#Requires -Version 5.1
# Runs as a bounded SYSTEM task on a clean, explicitly approved Windows lab only.
param([Parameter(Mandatory)][string]$LabRoot)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$script:LabRoot=(Resolve-Path -LiteralPath $LabRoot).Path
if($script:LabRoot -notmatch '^C:\\ProgramData\\SikkerheitLabAccess\\vps-v2-[a-f0-9]{32}$'){throw 'Owned lab root required'}
$script:Profile=Get-Content ($script:LabRoot+'\profile.json') -Raw|ConvertFrom-Json
if($script:LabRoot -ne $script:Profile.windowsRoot -or (Get-Content ($script:LabRoot+'\owner.txt') -Raw).Trim() -ne $script:Profile.identifier){throw 'Owner mismatch'}
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Native x64 LocalSystem required'}
. ($script:LabRoot+'\MsiLab.Common.ps1')
. ($script:LabRoot+'\VpsEnrollment.Common.ps1')
. ($script:LabRoot+'\VpsResilience.Common.ps1')
Add-Type -AssemblyName System.Security
$script:Install=Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
$script:Data=Join-Path $env:ProgramData 'Sikkerheit\Agent'
$script:LabDeadline=(Get-Date).AddMinutes(35)
$script:Checks=New-Object 'Collections.Generic.List[object]'
$script:KeyOwned=$false
$script:CleanupFallback=$false
$owned=$false
$result=[ordered]@{passed=$false;sid='S-1-5-18';platform='windows';configurationVersion=2;checks=$script:Checks;startedAt=[DateTime]::UtcNow.ToString('o');cleanupError=$null}
try {
    $manifest=Get-Content ($script:LabRoot+'\manifest.json') -Raw|ConvertFrom-Json
    foreach($entry in $manifest.files.PSObject.Properties){
        if($entry.Name -match '(^|/)\.\.(/|$)' -or $entry.Name.StartsWith('/') -or $entry.Name.Contains(':')){throw 'Unsafe manifest path'}
        $file=Join-Path $script:LabRoot $entry.Name
        if((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input refused'}
        if((Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant() -ne $entry.Value){throw 'Frozen input SHA mismatch'}
    }
    if(Get-VpsService){throw 'Existing agent service refused'}
    if((Read-LabProducts).Count -or (Test-Path $script:Install) -or (Test-Path $script:Data) -or (Test-Path 'HKLM:\SOFTWARE\Sikkerheit\Agent')){throw 'Existing agent material refused'}
    Assert-Vps 'default_device_keys_absent_before_install' (-not (Get-VpsKeyProof).present)
    if($script:Profile.origin -cne 'https://sikkerheit-vps-win-lab-20261024.tail12766b.ts.net/'){throw 'Unexpected VPS origin'}
    $msi=Join-Path $script:LabRoot 'Sikkerheit.Agent.msi'
    if((Get-FileHash $msi).Hash.ToLowerInvariant() -ne $script:Profile.msiSha256){throw 'MSI SHA mismatch'}
    Write-VpsCheckpoint 'system_ready'
    Wait-VpsControl 'start' 300
    # This configures only this PowerShell process, not Windows or the actual agent transport.
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $challenge=Invoke-WebRequest -Uri ($script:Profile.origin+'api/v1/agent/challenges') -Method Post -ContentType 'application/json' -Body '{"purpose":"enroll"}' -UseBasicParsing -TimeoutSec 25
    Assert-Vps 'ordinary_system_trusted_https_to_vps' ($challenge.StatusCode -eq 201 -and ($challenge.Content|ConvertFrom-Json).nonce)
    Initialize-LabSqlite ($script:LabRoot+'\payload\e_sqlite3.dll')
    $owned=$true
    $exit=Invoke-LabMsi ('/i "'+$msi+'"') ($script:LabRoot+'\install.log')
    Assert-Vps 'msi_install_no_reboot' ($exit -eq 0)
    [void](Wait-LabAgent)
    $service=Assert-VpsService
    $owner=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)") -MethodName GetOwnerSid
    Assert-Vps 'installed_service_is_localsystem' ($owner.Sid -eq 'S-1-5-18')
    $acl=Get-Acl -LiteralPath $script:Data
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Vps 'data_acl_system_only' ($acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq 'S-1-5-18' -and $rules[0].FileSystemRights -eq 'FullControl')
    $secret=Get-Content ($script:LabRoot+'\enrollment-secret.json') -Raw|ConvertFrom-Json
    if($secret.origin -cne $script:Profile.origin -or $secret.organizationId -ne $script:Profile.organizationId -or $secret.enrollmentKey -cnotmatch '^sikk_[A-Za-z0-9_-]{43}$'){throw 'Unexpected enrollment secret metadata'}
    $script:KeyOwned=$true
    [IO.File]::WriteAllText(($script:Data+'\enrollment.key'),$secret.enrollmentKey,[Text.UTF8Encoding]::new($false))
    $secret.enrollmentKey=$null
    Remove-Item -LiteralPath ($script:LabRoot+'\enrollment-secret.json') -Force
    Wait-Vps 'first delivered batch' {Test-VpsDelivery 1} 240
    $first=Get-VpsSnapshot
    $expected=@(1..24|ForEach-Object {'WIN-'+$_.ToString('000')})
    Assert-Vps 'v2_configuration_exact_24_win_checks' ($first.configuration.configSchemaVersion -eq 2 -and
        (@($first.configuration.activeCheckIds|Sort-Object)-join ',') -ceq ($expected-join ',') -and @($first.configuration.unsupportedCheckIds).Count -eq 0)
    Assert-Vps 'real_enrollment_and_protected_key' ($first.state.deviceId -and $first.key.present -and $first.dpapiDecrypts -and -not(Test-Path ($script:Data+'\enrollment.key')))
    Write-VpsJson 'first' $first
    Write-VpsCheckpoint 'first_delivered' $first
    Wait-VpsControl 'queue'
    Reset-VpsDue -Scan
    Wait-ResilienceQueue 2 1
    Reset-VpsDue -Scan
    Wait-ResilienceQueue 3 2
    $queued=Get-ResilienceSnapshot
    Assert-Vps 'two_real_native_batches_queued_in_backoff' ($queued.queueProofs.Count -eq 2 -and ($queued.queueProofs.sequence -join ',') -eq '2,3')
    Write-VpsJson 'queue' $queued
    Write-VpsCheckpoint 'queue_ready' $queued
    Wait-VpsControl 'crash'
    $before=Get-ResilienceSnapshot
    $service=Assert-VpsService
    if($service.State -ne 'Running' -or $service.ProcessId -ne $before.pid){throw 'Stable own PID required'}
    $crashedPid=[int]$service.ProcessId;$crashAt=[DateTime]::UtcNow
    Stop-Process -Id $crashedPid -Force
    # SCM alone performs this restart. No Start-Service inside the recovery interval.
    Wait-Vps 'SCM automatic recovery with backlog' {$v=Get-VpsService;$v.State -eq 'Running' -and $v.ProcessId -ne $crashedPid} 115
    Start-Sleep -Seconds 3
    $recovered=Get-ResilienceSnapshot
    $seconds=([DateTime]::UtcNow-$crashAt).TotalSeconds
    Assert-Vps 'scm_automatic_recovery_with_nonempty_queue' ($seconds -ge 55 -and $seconds -lt 115 -and $recovered.pid -ne $crashedPid)
    Assert-ResilienceContinuity $before $recovered 'scm_preserves_two_batch_bytes_identity_key_dpapi_sequence'
    Assert-Vps 'scm_crash_telemetry' ([int]$recovered.state.serviceStarts -gt [int]$before.state.serviceStarts -and $recovered.state.lastCrashAt)
    $events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=$crashAt} -ErrorAction SilentlyContinue|
        Where-Object {$_.ToXml() -match 'Sikkerheit'}|ForEach-Object {[ordered]@{id=$_.Id;at=$_.TimeCreated.ToUniversalTime().ToString('o')}})
    Assert-Vps 'scm_event_in_actual_utc_window' (@($events|Where-Object {$_.id -in @(7031,7034) -and [DateTimeOffset]::Parse($_.at) -ge [DateTimeOffset]::Parse($before.utc) -and [DateTimeOffset]::Parse($_.at) -le [DateTimeOffset]::Parse($recovered.utc)}).Count -gt 0)
    Write-VpsJson 'scm' ([ordered]@{before=$before;after=$recovered;seconds=$seconds;events=$events})
    Write-VpsCheckpoint 'scm_recovered' $recovered
    Wait-VpsControl 'upgrade'
    $upgradeBefore=Get-ResilienceSnapshot
    $upgradeMsi=Join-Path $script:LabRoot 'Sikkerheit.Agent.upgrade.msi'
    if((Get-FileHash $upgradeMsi).Hash.ToLowerInvariant() -ne $script:Profile.upgrade.msiSha256){throw 'Upgrade SHA mismatch'}
    $code=Invoke-LabMsi ('/i "'+$upgradeMsi+'"') ($script:LabRoot+'\upgrade.log')
    Assert-Vps 'registered_agent_msi_upgrade_no_reboot' ($code -eq 0)
    $script:ExpectedPayload=$script:LabRoot+'\payload-upgrade'
    [void](Wait-LabAgent);[void](Assert-VpsService)
    $products=@(Read-LabProducts)
    Assert-Vps 'upgrade_actual_payload_and_product_version' ($products.Count -eq 1 -and $products[0].PSChildName -ceq $script:Profile.upgrade.productCode -and
        $products[0].DisplayVersion -eq '0.3.4' -and [Diagnostics.FileVersionInfo]::GetVersionInfo($script:Install+'\Sikkerheit.Agent.dll').FileVersion -eq '0.3.4.0')
    $upgraded=Get-ResilienceSnapshot
    Assert-ResilienceContinuity $upgradeBefore $upgraded 'upgrade_preserves_real_registration_and_two_batch_bytes'
    Write-VpsJson 'upgrade-proof' ([ordered]@{before=$upgradeBefore;after=$upgraded;msiExitCode=$code})
    Write-VpsJson 'upgraded' $upgraded
    Write-VpsCheckpoint 'upgraded' $upgraded
    Wait-VpsControl 'release'
    Reset-ResilienceRetry
    Wait-Vps 'lost committed receipt retained in queue' {
        $s=Get-VpsSnapshot
        $s.state.state -eq 'Backoff' -and $s.queuedBatches -eq 2 -and [int]$s.state.lastAssignedSequence -eq 3
    } 180
    $lost=Get-ResilienceSnapshot
    Assert-ResilienceContinuity $upgraded $lost 'lost_success_receipt_preserves_exact_two_queued_batches'
    Write-VpsJson 'lost' $lost
    Write-VpsCheckpoint 'lost_response' $lost
    Wait-VpsControl 'resend'
    Reset-ResilienceRetry
    Wait-Vps 'duplicate receipt followed by FIFO drain' {Test-VpsDelivery 3} 240
    $drained=Get-ResilienceSnapshot
    Assert-Vps 'drained_real_identity_cng_dpapi_stable_no_drops' ($drained.queuedBatches -eq 0 -and $drained.state.deviceId -eq $first.state.deviceId -and
        $drained.installationId -ceq $first.installationId -and $drained.key.proofs[0].thumbprint -ceq $first.key.proofs[0].thumbprint -and $drained.dpapiSha256 -ceq $first.dpapiSha256)
    Write-VpsJson 'drained' $drained
    Write-VpsCheckpoint 'drained' $drained
    Wait-VpsControl 'revoke'
    Reset-VpsDue
    Wait-Vps 'network device_revoked cleanup' {
        $s=Get-VpsSnapshot
        $s.state.state -eq 'Revoked' -and -not $s.state.deviceId -and -not $s.configuration -and $s.queuedBatches -eq 0 -and -not $s.key.present
    } 180
    $revoked=Get-VpsSnapshot
    Assert-Vps 'network_revocation_clears_identity_configuration_queue_key' (-not $revoked.state.deviceId -and -not $revoked.configuration -and
        $revoked.queuedBatches -eq 0 -and -not $revoked.key.present)
    # 05/Revoked removes the device key/session/queue. The organization's DPAPI enrollment file
    # is distinct; the owned MSI uninstall below removes the entire data directory.
    $result.protectedEnrollmentPresentBeforeUninstall=[bool]$revoked.dpapiSha256
    Start-Sleep -Seconds 20
    Assert-Vps 'revoked_state_stays_terminal' ((Get-VpsSnapshot).state.state -eq 'Revoked')
    Write-VpsJson 'revoked' (Get-VpsSnapshot)
    $result.passed=$true
}catch{$result.failure=$_.Exception.Message}
finally {
    try {
        if($owned){
            $service=Get-VpsService
            if($service){[void](Assert-VpsService);Stop-Service Sikkerheit.Agent -ErrorAction SilentlyContinue}
            $product=@(Read-LabProducts)
            foreach($item in $product){
                if($item.PSChildName -cnotin @($script:Profile.productCode,$script:Profile.upgrade.productCode)){throw 'Foreign MSI product during cleanup'}
                $code=Invoke-LabMsi ('/x '+$item.PSChildName) ($script:LabRoot+'\uninstall.log')
                if($code -notin @(0,3010)){throw 'Uninstall failed'}
            }
            Remove-VpsOwnedKey
        }
        if(Test-Path ($script:LabRoot+'\enrollment-secret.json')){Remove-Item -LiteralPath ($script:LabRoot+'\enrollment-secret.json') -Force}
        $result.keyCleanupFallbackUsed=$script:CleanupFallback
        $result.ownInstallationRemoved=(-not(Get-VpsService) -and -not(Test-Path $script:Install) -and -not(Test-Path $script:Data) -and (Read-LabProducts).Count -eq 0)
        $result.deviceKeysAbsent=(-not(Get-VpsKeyProof).present)
        if(-not $result.ownInstallationRemoved -or -not $result.deviceKeysAbsent){throw 'Cleanup incomplete'}
    }catch{$result.cleanupError=$_.Exception.Message;$result.passed=$false}
    $result.finishedAt=[DateTime]::UtcNow.ToString('o')
    Write-VpsJson 'result' $result
    Write-VpsCheckpoint 'finished'
}
if(-not $result.passed){exit 1}
