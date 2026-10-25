#Requires -Version 5.1
param([Parameter(Mandatory)][string]$LabRoot)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$script:LabRoot=(Resolve-Path -LiteralPath $LabRoot).Path
$script:Profile=Get-Content ($script:LabRoot+'\profile.json') -Raw|ConvertFrom-Json
if($script:LabRoot -cne ('C:\ProgramData\SikkerheitLabAccess\vps-v2-'+$script:Profile.identifier) -or
    (Get-Content ($script:LabRoot+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier){throw 'Owner mismatch'}
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Native x64 SYSTEM required'}
. ($script:LabRoot+'\MsiLab.Common.ps1')
. ($script:LabRoot+'\VpsEnrollment.Common.ps1')
. ($script:LabRoot+'\TailscaleBaseline.ps1')
. ($script:LabRoot+'\SecurityQualification.Common.ps1')
Add-Type -AssemblyName System.Security
$script:Install='C:\Program Files\Sikkerheit\Agent';$script:Data='C:\ProgramData\Sikkerheit\Agent'
$script:FaultName='Sikkerheit.NativeComLab.'+$script:Profile.identifier
$script:Profile.faultClsid=[Guid]$script:Profile.faultClsid
$script:Checks=New-Object 'Collections.Generic.List[object]'
$script:LabDeadline=(Get-Date).AddMinutes(25)
$script:KeyOwned=$false;$script:CleanupFallback=$false;$script:ClsidOwned=$false
$owned=$false;$serveOwned=$false;$apiProcess=$null;$comProcess=$null;$faultOwned=$false
$result=[ordered]@{passed=$false;sid='S-1-5-18';rebootPerformed=$false;checks=$script:Checks;startedAt=[DateTime]::UtcNow.ToString('o');cleanupError=$null}
try {
    Write-VpsCheckpoint 'initializing'
    $manifest=Get-Content ($script:LabRoot+'\manifest.json') -Raw|ConvertFrom-Json
    foreach($entry in $manifest.files.PSObject.Properties){
        if($entry.Name -match '(^|/)\.\.(/|$)' -or $entry.Name.Contains(':') -or $entry.Name.StartsWith('/')){throw 'Unsafe manifest path'}
        if((Get-FileHash (Join-Path $script:LabRoot $entry.Name)).Hash.ToLowerInvariant() -ne $entry.Value){throw 'Input SHA mismatch'}
    }
    Assert-Vps 'clean_default_agent_and_device_keys' (-not(Get-VpsService) -and -not(Test-Path $script:Data) -and -not(Test-Path $script:Install) -and
        (Read-LabProducts).Count -eq 0 -and -not(Get-VpsKeyProof).present)
    $serveBefore=(& 'C:\Program Files\Tailscale\tailscale.exe' serve status --json)|ConvertFrom-Json|ConvertTo-Json -Depth 30 -Compress
    if($serveBefore -cne '{}'){throw 'Existing Serve refused'}
    foreach($port in @(8443,[int]$script:Profile.loopbackPort)){
        if(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue){throw 'Existing lab port listener refused'}
    }
    Add-SecurityHost
    Initialize-LabSqlite ($script:LabRoot+'\payload\e_sqlite3.dll')
    Invoke-SecurityProbe 'audit-policy'
    Write-VpsCheckpoint 'audit_enabled'
    Assert-Vps 'bounded_audit_instrumentation_enabled' (Test-Path ($script:LabRoot+'\audit-enabled.json'))
    $marker='SK_NATIVE_LOG_MARKER_'+$script:Profile.identifier
    & ($env:SystemRoot+'\System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -NonInteractive -Command ("Write-Output '"+$marker+"' | Out-Null")
    if($LASTEXITCODE -ne 0){throw 'PowerShell positive control failed'}
    $apiProcess=Start-SecurityProcess 'api'
    Wait-Vps 'owned API readiness' {Test-Path ($script:LabRoot+'\api-ready.json')} 30
    if($script:Profile.PSObject.Properties.Name -notcontains 'externalLabHttps' -or -not $script:Profile.externalLabHttps){
        $serveOwned=$true
        & 'C:\Program Files\Tailscale\tailscale.exe' serve --bg --https=8443 ('http://127.0.0.1:'+$script:Profile.loopbackPort) *> ($script:LabRoot+'\serve.private.log')
        if($LASTEXITCODE -ne 0){throw 'Own HTTPS Serve failed; no login/auth key will be created'}
    }
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $challenge=Invoke-WebRequest -Uri ($script:Profile.origin+'api/v1/agent/challenges') -Method Post -Body '{"purpose":"enroll"}' -ContentType application/json -UseBasicParsing -TimeoutSec 45
    Assert-Vps 'ordinary_system_trusted_https_to_own_fixture' ($challenge.StatusCode -eq 201)
    $msi=$script:LabRoot+'\Sikkerheit.Agent.msi'
    if((Get-FileHash $msi).Hash.ToLowerInvariant() -cne $script:Profile.msiSha256){throw 'MSI SHA mismatch'}
    $owned=$true
    Assert-Vps 'exact_msi_installed_without_reboot' ((Invoke-LabMsi ('/i "'+$msi+'"') ($script:LabRoot+'\install.log')) -eq 0)
    [void](Wait-LabAgent);[void](Assert-VpsService)
    $script:KeyOwned=$true
    Invoke-SecurityProbe 'seed-agent-key'
    Wait-Vps 'real native MSI scan and session' {Test-VpsDelivery 1} 240
    $first=Get-VpsSnapshot
    Write-VpsJson 'installed-first' $first
    Write-VpsCheckpoint 'msi_enrolled' $first
    $api=Get-Content ($script:LabRoot+'\api-state.json') -Raw|ConvertFrom-Json
    Assert-Vps 'actual_enrollment_cng_dpapi_and_bearer_used' ($first.dpapiDecrypts -and $first.key.present -and $api.signedSessions -ge 1 -and $api.canaryCount -ge 2 -and $api.schemaViolations -eq 0)
    $acl=Get-Acl $script:Data;$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Vps 'data_system_only_acl' ($acl.AreAccessRulesProtected -and $rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq 'S-1-5-18')
    $public=[ordered]@{identifier=$script:Profile.identifier;operatorSid=$script:Profile.operatorSid;keyProvider=$first.key.proofs[0].provider}
    $public|ConvertTo-Json|Set-Content ($script:LabRoot+'\probe\user-config.json') -Encoding UTF8
    & icacls.exe ($script:LabRoot+'\probe') /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Own public probe read access failed'}
    Invoke-SecurityProbe 'restricted' @([string]$script:Profile.adminSourcePid)
    $user=Get-Content ($script:LabRoot+'\user-result.private.json') -Raw|ConvertFrom-Json
    Assert-Vps 'real_medium_nonadministrator_access_denials' ($user.passed -and -not $user.system -and -not $user.administrator -and $user.sid -ceq $script:Profile.operatorSid -and $user.checks.Count -eq 8)
    $afterUser=Get-VpsSnapshot
    Assert-Vps 'denial_probes_do_not_modify_agent_or_key' ($afterUser.pid -eq $first.pid -and $afterUser.dpapiSha256 -ceq $first.dpapiSha256 -and $afterUser.key.proofs[0].thumbprint -ceq $first.key.proofs[0].thumbprint)
    Write-VpsCheckpoint 'access_passed' $afterUser
    Set-Content ($script:LabRoot+'\revoke-agent.flag') -Value 'own fake backend revoke' -Encoding ASCII
    Reset-VpsDue
    Wait-Vps 'original agent network revocation' {$s=Get-VpsSnapshot;$s.state.state -eq 'Revoked' -and -not $s.key.present -and $s.queuedBatches -eq 0} 120
    Assert-Vps 'original_agent_revoked_cng_cleaned' (-not(Get-VpsKeyProof).present)
    Stop-Service Sikkerheit.Agent
    Assert-Vps 'msi_uninstall' ((Invoke-LabMsi ('/x '+$script:Profile.productCode) ($script:LabRoot+'\uninstall.log')) -eq 0)
    $owned=$false
    Remove-Item ($script:LabRoot+'\revoke-agent.flag') -Force
    $clsidPath='HKLM:\SOFTWARE\Classes\CLSID\'+$script:Profile.faultClsid.ToString('B')
    if(Test-Path $clsidPath){throw 'Existing CLSID refused'}
    [void](New-Item ($clsidPath+'\LocalServer32') -Force)
    Set-Item ($clsidPath+'\LocalServer32') -Value ('"'+$script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe" com-server "'+$script:LabRoot+'"')
    $script:ClsidOwned=$true
    $comProcess=Start-SecurityProcess 'com-server'
    Wait-Vps 'COM fixture readiness' {Test-Path ($script:LabRoot+'\com-ready.json')} 20
    Invoke-SecurityProbe 'com-smoke'
    Assert-Vps 'actual_out_of_process_com_fixture' (Test-Path ($script:LabRoot+'\com-smoke.json'))
    Invoke-SecurityProbe 'claim-fault-key'
    $faultPath='"'+$script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe" fault-service "'+$script:LabRoot+'"'
    [void](New-Service -Name $script:FaultName -BinaryPathName $faultPath -DisplayName $script:FaultName -StartupType Manual)
    $faultOwned=$true
    & sc.exe failure $script:FaultName reset= 86400 actions= restart/60000/restart/60000/restart/60000|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Own recovery configuration failed'}
    & sc.exe failureflag $script:FaultName 1|Out-Null
    Start-Service $script:FaultName
    Wait-Vps 'fault service PID' {$s=Assert-OwnFaultService;$s.State -eq 'Running' -and $s.ProcessId -gt 0} 30
    $faultBefore=Assert-OwnFaultService;$faultPid=[int]$faultBefore.ProcessId
    $faultAt=[DateTime]::UtcNow
    Write-VpsCheckpoint 'native_fault_started'
    Invoke-SecurityProbe 'wait-exit' @([string]$faultPid)
    $exit=Get-Content ($script:LabRoot+'\fault-process-exit.json') -Raw|ConvertFrom-Json
    $critical=Get-Content ($script:LabRoot+'\fault-exit.json') -Raw|ConvertFrom-Json
    Assert-Vps 'three_actual_native_waits_trigger_original_worker_exit_one' ($exit.exitCode -eq 1 -and $critical.abandoned -eq 3 -and $critical.shouldExit -and
        (Test-Path ($script:LabRoot+'\com-entered-1.json')) -and (Test-Path ($script:LabRoot+'\wmi-entered-2.json')) -and (Test-Path ($script:LabRoot+'\wmi-entered-3.json')))
    Wait-Vps 'SCM recovery after original worker exit' {$s=Assert-OwnFaultService;$s.State -eq 'Running' -and $s.ProcessId -ne $faultPid -and (Test-Path ($script:LabRoot+'\fault-recovered.json'))} 115
    $recovered=Get-Content ($script:LabRoot+'\fault-recovered.json') -Raw|ConvertFrom-Json
    Assert-Vps 'scm_restarts_native_fault_fixture_and_crash_is_persisted' ($recovered.pid -ne $faultPid -and $recovered.serviceStarts -ge 2 -and $recovered.lastCrashAt -and $recovered.abandoned -eq 0 -and -not $recovered.shouldExit)
    $events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=$faultAt} -ErrorAction SilentlyContinue|
        Where-Object {$_.ToXml().Contains($script:FaultName) -and $_.Id -in @(7031,7034) -and $_.TimeCreated.ToUniversalTime() -ge $faultAt}|ForEach-Object {@{id=$_.Id;at=$_.TimeCreated.ToUniversalTime().ToString('o')}})
    Assert-Vps 'actual_scm_failure_event_for_owned_fixture' ($events.Count -gt 0)
    Write-VpsJson 'fault-scm' @{oldPid=$faultPid;newPid=$recovered.pid;events=$events;exit=$exit;recovered=$recovered}
    Start-Sleep -Seconds 20
    Assert-Vps 'recovered_fixture_remains_alive' ((Assert-OwnFaultService).ProcessId -eq $recovered.pid)
    Stop-Service $script:FaultName
    $api=Get-Content ($script:LabRoot+'\api-state.json') -Raw|ConvertFrom-Json
    Assert-Vps 'three_collector_timeouts_reach_authenticated_schema_valid_batch' (@($api.scans|Where-Object {$_.timeouts -eq 3 -and $_.checkCount -eq 24}).Count -ge 1 -and $api.schemaViolations -eq 0)
    Write-VpsCheckpoint 'native_fault_passed'
    Invoke-SecurityProbe 'audit'
    $audit=Get-Content ($script:LabRoot+'\log-audit.json') -Raw|ConvertFrom-Json
    Assert-Vps 'no_canary_credentials_in_live_4688_4104_application_logs' ($audit.passed -and $audit.findings.Count -eq 0 -and $audit.credentialCanaries -ge 2)
    $result.passed=$true
}catch{$result.failure=$_.Exception.Message}
finally {
    try {
        if($faultOwned){$s=Assert-OwnFaultService;if($s.State -ne 'Stopped'){Stop-Service $script:FaultName -ErrorAction SilentlyContinue}; & sc.exe delete $script:FaultName|Out-Null;if($LASTEXITCODE -ne 0){throw 'Own fault service delete failed'}}
        Stop-SecurityProcess $comProcess 'com-server'
        Stop-SecurityProcess $apiProcess 'api'
        if(Test-Path ($script:LabRoot+'\fault-key-owned.flag')){Invoke-SecurityProbe 'cleanup-fault-key'}
        Remove-OwnClsid
        if($owned){
            if(Get-VpsService){[void](Assert-VpsService);Stop-Service Sikkerheit.Agent -ErrorAction SilentlyContinue}
            foreach($product in @(Read-LabProducts)){if($product.PSChildName -cne $script:Profile.productCode){throw 'Foreign MSI during cleanup'};$c=Invoke-LabMsi ('/x '+$product.PSChildName) ($script:LabRoot+'\cleanup-uninstall.log');if($c -notin @(0,3010)){throw 'MSI cleanup failed'}}
        }
        Remove-VpsOwnedKey
        if($serveOwned){
            $current=& 'C:\Program Files\Tailscale\tailscale.exe' serve status --json
            if(($current|Out-String).Contains(('http://127.0.0.1:'+$script:Profile.loopbackPort))){& 'C:\Program Files\Tailscale\tailscale.exe' serve --https=8443 off *> ($script:LabRoot+'\serve-close.private.log');if($LASTEXITCODE -ne 0){throw 'Own Serve cleanup failed'}}
        }
        Restore-SecurityHost
        if(Test-Path ($script:LabRoot+'\audit-before.json')){Invoke-SecurityProbe 'restore-audit'}
        if(Test-Path ($script:LabRoot+'\audit-canaries.private.json')){Remove-Item ($script:LabRoot+'\audit-canaries.private.json') -Force}
        $result.keyCleanupFallbackUsed=$script:CleanupFallback
        $result.ownInstallationRemoved=(-not(Get-VpsService) -and -not(Test-Path $script:Data) -and -not(Test-Path $script:Install) -and (Read-LabProducts).Count -eq 0)
        $result.defaultKeysAbsent=(-not(Get-VpsKeyProof).present)
        $result.ownFaultServiceRemoved=(-not(Assert-OwnFaultService))
        $result.serveRestored=(((& 'C:\Program Files\Tailscale\tailscale.exe' serve status --json)|ConvertFrom-Json|ConvertTo-Json -Depth 30 -Compress) -ceq '{}')
        $result.auditRestored=((Test-Path ($script:LabRoot+'\audit-restored.json')) -or -not(Test-Path ($script:LabRoot+'\audit-before.json')))
        if(-not $result.ownInstallationRemoved -or -not $result.defaultKeysAbsent -or -not $result.ownFaultServiceRemoved -or -not $result.serveRestored -or -not $result.auditRestored){throw 'Cleanup incomplete'}
    }catch{$result.cleanupError=$_.Exception.Message;$result.passed=$false}
    $result.finishedAt=[DateTime]::UtcNow.ToString('o');Write-VpsJson 'result' $result;Write-VpsCheckpoint 'finished'
}
if(-not $result.passed){exit 1}
