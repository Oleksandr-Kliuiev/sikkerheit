#Requires -Version 5.1
param([Parameter(Mandatory)][string]$LabRoot,[ValidateSet('build','prepare','verify','cleanup')][string]$Phase)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$script:LabRoot=(Resolve-Path $LabRoot).Path
$script:Profile=Get-Content ($LabRoot+'\profile.json') -Raw|ConvertFrom-Json
if($LabRoot -cne ('C:\ProgramData\SikkerheitLabAccess\vps-v2-'+$script:Profile.identifier) -or
 (Get-Content ($LabRoot+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier -or
 $script:Profile.scenario -cne 'power-reboot' -or -not $script:Profile.rebootAllowed -or
 $script:Profile.origin -cne 'https://127.0.0.1:29845/'){throw 'Approved owned loopback reboot lab required'}
if($Phase -eq 'build'){
 if((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Test-Path ($LabRoot+'\Sikkerheit.Agent.msi'))){throw 'Fresh build required'}
 $msi=$LabRoot+'\Sikkerheit.Agent.msi'
 $null=& ($LabRoot+'\Native\Build-Msi.ps1') -Version 0.3.3 -Manufacturer 'Sikkerheit Lab' -ServerUrl $script:Profile.origin -Architecture x64 -PublishDirectory ($LabRoot+'\payload') -Output $msi
 $null=& ($LabRoot+'\Native\Test-Msi.ps1') -Path $msi -Architecture x64 -Version 0.3.3
 $installer=New-Object -ComObject WindowsInstaller.Installer;$db=$installer.OpenDatabase($msi,0)
 try{$v=$db.OpenView('SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode''');$v.Execute();$product=[string]$v.Fetch().StringData(1);$v.Close()
 @{msiSha256=(Get-FileHash $msi).Hash.ToLowerInvariant();productCode=$product;nativeDatabaseChecksPassed=$true;installed=$false}|ConvertTo-Json|Set-Content ($LabRoot+'\build-result.json') -Encoding UTF8
 }finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
 return
}
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM required'}
. ($LabRoot+'\MsiLab.Common.ps1');. ($LabRoot+'\VpsEnrollment.Common.ps1')
. ($LabRoot+'\SecurityQualification.Common.ps1');. ($LabRoot+'\TailscaleBaseline.ps1')
Add-Type -AssemblyName System.Security
$script:Install='C:\Program Files\Sikkerheit\Agent';$script:Data='C:\ProgramData\Sikkerheit\Agent'
$script:Checks=New-Object 'Collections.Generic.List[object]';$script:LabDeadline=(Get-Date).AddMinutes(8)
function Save-PowerSnapshot([string]$Name){
 Invoke-SecurityProbe 'power-snapshot'
 Copy-Item ($LabRoot+'\power-material.json') ($LabRoot+'\material-'+$Name+'.json')
 $s=Get-VpsSnapshot
 $s.boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
 $s.creation=(Get-CimInstance Win32_Process -Filter ('ProcessId='+$s.pid)).CreationDate.ToUniversalTime().ToString('o')
 Write-VpsJson ('snapshot-'+$Name) $s
 return $s
}
try{
 if($Phase -eq 'prepare'){
  if(Test-Path ($LabRoot+'\installation-owned.json')){throw 'Fresh attempt required'}
  if((Get-VpsService) -or (Test-Path $script:Install) -or (Test-Path $script:Data) -or (Read-LabProducts).Count){throw 'Existing installation refused'}
  Invoke-SecurityProbe 'standalone-preflight'
  Write-VpsJson 'baseline-before' (Get-SecurityBaseline)
  $bitlocker=Get-BitLockerVolume -MountPoint C:
  Assert-Vps 'os_volume_fully_decrypted' ($bitlocker.VolumeStatus -eq 'FullyDecrypted' -and $bitlocker.ProtectionStatus -eq 'Off')
  foreach($name in @('sshd','Tailscale')){$s=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'");Assert-Vps ($name+'_automatic_running') ($s.State -eq 'Running' -and $s.StartMode -eq 'Auto')}
  $prefs=(& 'C:\Program Files\Tailscale\tailscale.exe' debug prefs)|ConvertFrom-Json
  if($LASTEXITCODE -ne 0){throw 'Tailscale preferences unavailable'}
  Assert-Vps 'tailscale_unattended_explicitly_enabled' ($prefs.ForceDaemon -eq $true -and $prefs.WantRunning -eq $true)
  $msi=$LabRoot+'\Sikkerheit.Agent.msi'
  if((Get-FileHash $msi).Hash.ToLowerInvariant() -cne $script:Profile.msiSha256){throw 'MSI SHA mismatch'}
  Write-VpsJson 'installation-owned' @{identifier=$script:Profile.identifier;msiSha256=$script:Profile.msiSha256}
  Assert-Vps 'installed_owned_msi_without_reboot' ((Invoke-LabMsi ('/i "'+$msi+'"') ($LabRoot+'\install.log')) -eq 0)
  [void](Wait-LabAgent);[void](Assert-VpsService)
  Stop-Service Sikkerheit.Agent
  Invoke-SecurityProbe 'power-seed'
  Start-Service Sikkerheit.Agent;[void](Wait-LabAgent)
  Initialize-LabSqlite ($LabRoot+'\payload\e_sqlite3.dll')
  $s=Save-PowerSnapshot 'before'
  Assert-Vps 'two_synthetic_queued_batches_and_protected_key' ($s.queuedBatches -eq 2 -and $s.key.present -and $s.dpapiDecrypts)
 }elseif($Phase -eq 'verify'){
  # No Start-Service here: only SCM may start the installed service after boot.
  Wait-Vps 'automatic installed-agent startup' {$s=Get-VpsService;$s -and $s.State -eq 'Running'} 180
  [void](Assert-VpsService)
  Initialize-LabSqlite ($LabRoot+'\payload\e_sqlite3.dll')
  $a=Get-Content ($LabRoot+'\snapshot-before.json') -Raw|ConvertFrom-Json
  $b=Save-PowerSnapshot 'after'
  $m=Get-Content ($LabRoot+'\material-before.json') -Raw|ConvertFrom-Json
  $n=Get-Content ($LabRoot+'\material-after.json') -Raw|ConvertFrom-Json
  Assert-Vps 'actual_new_os_boot_and_agent_process' ([DateTime]::Parse($b.boot) -gt [DateTime]::Parse($a.boot) -and [DateTime]::Parse($b.creation) -ge [DateTime]::Parse($b.boot))
  Assert-Vps 'automatic_localsystem_agent_start' ($b.serviceState -eq 'Running' -and $b.serviceAccount -eq 'LocalSystem' -and [int]$b.state.serviceStarts -gt [int]$a.state.serviceStarts)
  Assert-Vps 'installation_identity_preserved' ($a.installationId -ceq $b.installationId)
  Assert-Vps 'same_dpapi_cipher_decrypts_after_boot' ($a.dpapiSha256 -ceq $b.dpapiSha256 -and $b.dpapiDecrypts)
  Assert-Vps 'same_cng_key_signs_after_boot' ($m.keyThumbprint -ceq $n.keyThumbprint -and $m.keyProtection -ceq $n.keyProtection -and $n.cngSigns)
  Assert-Vps 'exact_queue_bytes_and_fifo_survive_boot' (($m.batches|ConvertTo-Json -Compress) -ceq ($n.batches|ConvertTo-Json -Compress) -and $n.batches.Count -eq 2 -and $n.lastAssignedSequence -eq 2)
  foreach($name in @('sshd','Tailscale')){$s=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'");Assert-Vps ($name+'_automatic_service_running_after_boot') ($s.State -eq 'Running' -and $s.StartMode -eq 'Auto')}
  $vpn=(& 'C:\Program Files\Tailscale\tailscale.exe' status --json)|ConvertFrom-Json
  if($LASTEXITCODE -ne 0){throw 'Tailscale status unavailable'}
  Assert-Vps 'tailscale_profile_connected_after_boot' ($vpn.BackendState -ceq 'Running' -and $vpn.Self.Online -eq $true)
  $events=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=[DateTime]::Parse($a.utc);Id=@(12,13,1074,6005,6006)} -ErrorAction SilentlyContinue|Select-Object Id,ProviderName,TimeCreated,Message)
  Write-VpsJson 'power-events' $events
 }else{
  if(Test-Path ($LabRoot+'\installation-owned.json')){
   if(Get-VpsService){[void](Assert-VpsService);Stop-Service Sikkerheit.Agent}
   Invoke-SecurityProbe 'standalone-material-cleanup'
   foreach($product in @(Read-LabProducts)){
    if($product.PSChildName -cne $script:Profile.productCode){throw 'Foreign MSI refused'}
    Assert-Vps 'owned_msi_uninstalled' ((Invoke-LabMsi ('/x '+$product.PSChildName) ($LabRoot+'\uninstall.log')) -eq 0)
   }
  }
  Invoke-SecurityProbe 'standalone-postflight'
  Write-VpsJson 'baseline-after' (Get-SecurityBaseline)
 }
 Write-VpsJson ('phase-'+$Phase) @{passed=$true;phase=$Phase;checks=$script:Checks;sid='S-1-5-18';utc=[DateTime]::UtcNow.ToString('o')}
}catch{
 Write-VpsJson ('phase-'+$Phase) @{passed=$false;phase=$Phase;checks=$script:Checks;error=$_.Exception.Message;sid='S-1-5-18'}
 exit 1
}
