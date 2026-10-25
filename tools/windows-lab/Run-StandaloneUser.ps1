#Requires -Version 5.1
param([Parameter(Mandatory)][string]$LabRoot)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$script:LabRoot=(Resolve-Path -LiteralPath $LabRoot).Path
$script:Profile=[IO.File]::ReadAllText($script:LabRoot+'\profile.json')|ConvertFrom-Json
if($script:LabRoot -cne ('C:\ProgramData\SikkerheitLabAccess\vps-v2-'+$script:Profile.identifier) -or
    (Get-Content ($script:LabRoot+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Owned x64 SYSTEM root required'}
. ($script:LabRoot+'\MsiLab.Common.ps1');. ($script:LabRoot+'\VpsEnrollment.Common.ps1')
. ($script:LabRoot+'\TailscaleBaseline.ps1');. ($script:LabRoot+'\SecurityQualification.Common.ps1');. ($script:LabRoot+'\StandaloneUser.Common.ps1')
Add-Type -AssemblyName System.Security
$script:Install='C:\Program Files\Sikkerheit\Agent';$script:Data='C:\ProgramData\Sikkerheit\Agent'
$script:Checks=New-Object 'Collections.Generic.List[object]';$script:LabDeadline=(Get-Date).AddMinutes(10)
$ownedInstall=$false;$publicOwned=$false
$errors=New-Object 'Collections.Generic.List[string]'
$result=[ordered]@{passed=$false;checks=$script:Checks;rebootPerformed=$false;startedAt=[DateTime]::UtcNow.ToString('o');cleanupErrors=$errors}
try{
    Write-VpsCheckpoint 'preflight'
    $manifest=[IO.File]::ReadAllText($script:LabRoot+'\manifest.json')|ConvertFrom-Json
    foreach($entry in $manifest.files.PSObject.Properties){if((Get-FileHash (Join-Path $script:LabRoot $entry.Name)).Hash.ToLowerInvariant() -cne $entry.Value){throw 'Input hash mismatch'}}
    Assert-Vps 'clean_installation_baseline' (-not(Get-VpsService) -and -not(Test-Path $script:Install) -and -not(Test-Path $script:Data) -and (Read-LabProducts).Count -eq 0)
    Invoke-SecurityProbe 'standalone-preflight'
    Assert-Vps 'system_proves_default_key_absent' (([IO.File]::ReadAllText($script:LabRoot+'\system-preflight.json')|ConvertFrom-Json).passed)
    if(Test-Path $script:Profile.publicRoot){throw 'Existing public fixture refused'}
    [void](New-Item -ItemType Directory -Path $script:Profile.publicRoot)
    $publicOwned=$true
    & icacls.exe $script:Profile.publicRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Protected public fixture required'}
    Set-Content ($script:Profile.publicRoot+'\owner.txt') $script:Profile.identifier -Encoding ASCII
    Copy-Item ($script:LabRoot+'\probe\*') $script:Profile.publicRoot -Recurse
    Invoke-SecurityProbe 'start-standard-control'
    Write-VpsCheckpoint 'user_control_started'
    [void](Read-StandaloneSession 'separate-session-control')
    Finish-StandaloneRun 'control'
    Write-VpsCheckpoint 'user_control_passed'
    $msi=$script:LabRoot+'\Sikkerheit.Agent.msi'
    if((Get-FileHash $msi).Hash.ToLowerInvariant() -cne $script:Profile.msiSha256){throw 'MSI changed'}
    $ownedInstall=$true
    Write-VpsJson 'installation-owned' @{identifier=$script:Profile.identifier;msiSha256=$script:Profile.msiSha256}
    Assert-Vps 'loopback_msi_install_no_reboot' ((Invoke-LabMsi ('/i "'+$msi+'"') ($script:LabRoot+'\install.log')) -eq 0)
    [void](Wait-LabAgent);[void](Assert-VpsService)
    Initialize-LabSqlite ($script:LabRoot+'\payload\e_sqlite3.dll')
    Invoke-SecurityProbe 'standalone-seed'
    $beforeUser=Get-VpsSnapshot
    Write-VpsJson 'material-before-user' $beforeUser
    $rules=@((Get-Acl $script:Data).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    Assert-Vps 'actual_system_only_data_acl_and_dpapi_cng' ($rules.Count -eq 1 -and $rules[0].IdentityReference.Value -ceq 'S-1-5-18' -and $beforeUser.key.present -and $beforeUser.dpapiDecrypts)
    Invoke-SecurityProbe 'run-standard-user'
    Write-VpsCheckpoint 'user_access_started'
    $proof=Read-StandaloneSession 'separate-session-access'
    Assert-Vps 'eight_actual_denials_from_standalone_user_process' ($proof.result.access.checks.Count -eq 8 -and @($proof.result.access.checks|Where-Object {-not $_.passed}).Count -eq 0)
    Finish-StandaloneRun 'access'
    $afterUser=Get-VpsSnapshot
    Write-VpsJson 'material-after-user' $afterUser
    Assert-Vps 'agent_identity_cipher_and_key_unchanged' ($beforeUser.pid -eq $afterUser.pid -and $beforeUser.installationId -ceq $afterUser.installationId -and
        $beforeUser.dpapiSha256 -ceq $afterUser.dpapiSha256 -and $beforeUser.key.proofs[0].thumbprint -ceq $afterUser.key.proofs[0].thumbprint)
    Write-VpsCheckpoint 'user_access_passed'
    $result.passed=$true
}catch{$result.failure=$_.Exception.Message}
finally{
    # Cleanup concerns are independent: a profile failure must not leave an agent/key installed.
    try{if(Test-Path ($script:LabRoot+'\account-owned.json')){Invoke-SecurityProbe 'remove-standard-task'}}catch{$errors.Add('task: '+$_.Exception.Message)}
    try{Remove-StandaloneProfile;if(Test-Path ($script:LabRoot+'\account-owned.json')){Invoke-SecurityProbe 'remove-standard-account'}}catch{$errors.Add('account/profile: '+$_.Exception.Message)}
    try{
        if($ownedInstall -and (Get-VpsService)){[void](Assert-VpsService);Stop-Service Sikkerheit.Agent -ErrorAction SilentlyContinue}
        Invoke-SecurityProbe 'standalone-material-cleanup'
    }catch{$errors.Add('material: '+$_.Exception.Message)}
    try{
        if($ownedInstall){foreach($product in @(Read-LabProducts)){if($product.PSChildName -cne $script:Profile.productCode){throw 'Foreign MSI refused'};if((Invoke-LabMsi ('/x '+$product.PSChildName) ($script:LabRoot+'\uninstall.log')) -ne 0){throw 'MSI uninstall failed'}}}
    }catch{$errors.Add('MSI: '+$_.Exception.Message)}
    try{
        if($publicOwned){
            if((Get-Content ($script:Profile.publicRoot+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier){throw 'Public owner mismatch'}
            if(@(Get-ChildItem $script:Profile.publicRoot -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Linked public fixture refused'}
            Remove-Item -LiteralPath $script:Profile.publicRoot -Recurse -Force
        }
    }catch{$errors.Add('public fixture: '+$_.Exception.Message)}
    $result.installationRemoved=(-not(Get-VpsService) -and -not(Test-Path $script:Data) -and -not(Test-Path $script:Install) -and (Read-LabProducts).Count -eq 0)
    $result.defaultKeyAbsent=(-not(Get-VpsKeyProof).present)
    $result.userTaskRemoved=(-not(Get-ScheduledTask ('Sikkerheit-Standalone-'+$script:Profile.identifier) -ErrorAction SilentlyContinue))
    $result.accountRemoved=(-not(Get-LocalUser -Name $script:Profile.testUserName -ErrorAction SilentlyContinue))
    $result.publicRootRemoved=(-not(Test-Path $script:Profile.publicRoot))
    if($errors.Count -gt 0 -or -not $result.installationRemoved -or -not $result.defaultKeyAbsent -or -not $result.userTaskRemoved -or -not $result.accountRemoved -or -not $result.publicRootRemoved){$result.passed=$false}
    $result.finishedAt=[DateTime]::UtcNow.ToString('o');Write-VpsJson 'result' $result;Write-VpsCheckpoint 'finished'
}
if(-not $result.passed){exit 1}
