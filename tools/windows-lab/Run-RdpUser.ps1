#Requires -Version 5.1
param([Parameter(Mandatory)][string]$LabRoot,[ValidateSet('prepare','verify','cleanup')][string]$Phase)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$script:LabRoot=(Resolve-Path $LabRoot).Path
$script:Profile=[IO.File]::ReadAllText($LabRoot+'\profile.json')|ConvertFrom-Json
if($LabRoot -cne ('C:\ProgramData\SikkerheitLabAccess\vps-v2-'+$script:Profile.identifier) -or
    (Get-Content ($LabRoot+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Owned SYSTEM root required'}
. ($LabRoot+'\MsiLab.Common.ps1');. ($LabRoot+'\VpsEnrollment.Common.ps1')
. ($LabRoot+'\SecurityQualification.Common.ps1');. ($LabRoot+'\StandaloneUser.Common.ps1')
Add-Type -AssemblyName System.Security
$script:Install='C:\Program Files\Sikkerheit\Agent';$script:Data='C:\ProgramData\Sikkerheit\Agent'
$script:Checks=New-Object 'Collections.Generic.List[object]';$script:LabDeadline=(Get-Date).AddMinutes(5)
$errors=New-Object 'Collections.Generic.List[string]'
try {
 if($Phase -eq 'prepare'){
    if(Test-Path ($LabRoot+'\rdp-sessions-before.json')){throw 'Fresh run required'}
    $sessions=(& ($LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe') rdp-sessions $LabRoot)|ConvertFrom-Json
    $console=@($sessions|Where-Object {$_.User -ceq 'Brukar'})
    if($console.Count -ne 1 -or $console[0].State -ne 0 -or $console[0].Protocol -ne 0 -or $console[0].LockFlag -notin @(0,1)){throw 'A known existing console state is required for exact restoration'}
    Write-VpsJson 'rdp-sessions-before' $sessions
    Invoke-SecurityProbe 'standalone-preflight'
    if((Get-VpsService) -or (Test-Path $script:Install) -or (Test-Path $script:Data) -or (Read-LabProducts).Count){throw 'Existing installation refused'}
    $msi=$LabRoot+'\Sikkerheit.Agent.msi'
    if((Get-FileHash $msi).Hash.ToLowerInvariant() -cne $script:Profile.msiSha256){throw 'MSI hash mismatch'}
    Write-VpsJson 'installation-owned' @{identifier=$script:Profile.identifier;msiSha256=$script:Profile.msiSha256}
    Assert-Vps 'installed_loopback_msi' ((Invoke-LabMsi ('/i "'+$msi+'"') ($LabRoot+'\install.log')) -eq 0)
    [void](Wait-LabAgent);[void](Assert-VpsService)
    Initialize-LabSqlite ($LabRoot+'\payload\e_sqlite3.dll');Invoke-SecurityProbe 'standalone-seed'
    Write-VpsJson 'material-before-user' (Get-VpsSnapshot)
    $public=$script:Profile.publicRoot
    if(Test-Path $public){throw 'Existing public fixture refused'}
    [void](New-Item -ItemType Directory $public)
    & icacls.exe $public /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Private fixture ACL failed'}
    Set-Content ($public+'\owner.txt') $script:Profile.identifier -Encoding ASCII
    Copy-Item ($LabRoot+'\probe\*') $public -Recurse
    Invoke-SecurityProbe 'create-rdp-account'
    $owned=Get-Content ($LabRoot+'\account-owned.json') -Raw|ConvertFrom-Json
    Add-LocalGroupMember -SID 'S-1-5-32-555' -Member $owned.sid
    & icacls.exe $public /grant ('*'+$owned.sid+':(OI)(CI)RX')|Out-Null
    if($LASTEXITCODE -ne 0){throw 'User fixture RX failed'}
    [void](New-Item -ItemType Directory ($public+'\results'))
    & icacls.exe ($public+'\results') /grant ('*'+$owned.sid+':(OI)(CI)M')|Out-Null
    if($LASTEXITCODE -ne 0){throw 'User results ACL failed'}
    $csc=$env:SystemRoot+'\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $csc /nologo /target:winexe ('/out:'+$public+'\RdpAccessWindow.exe') /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll ($LabRoot+'\RdpAccessWindow.cs') *> ($LabRoot+'\gui-build.log')
    if($LASTEXITCODE -ne 0){throw 'GUI build failed'}
    $shell=New-Object -ComObject WScript.Shell
    $shortcut=$shell.CreateShortcut($public+'\Run access checks.lnk');$shortcut.TargetPath=$public+'\RdpAccessWindow.exe';$shortcut.Arguments='"'+$public+'"';$shortcut.WorkingDirectory=$public;$shortcut.Save()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
    Write-VpsJson 'rdp-ready' @{passed=$true;user=$owned.name;sid=$owned.sid;checks=$script:Checks}
 } elseif($Phase -eq 'verify'){
    $result=Get-Content ($script:Profile.publicRoot+'\results\user-result.json') -Raw|ConvertFrom-Json
    $owned=Get-Content ($LabRoot+'\account-owned.json') -Raw|ConvertFrom-Json
    $i=$result.identity;$process=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$i.pid)
    if(-not $process){throw 'User probe exited before independent verification'}
    $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
    $logs=@(Get-CimAssociatedInstance -InputObject $process -Association Win32_SessionProcess -ResultClassName Win32_LogonSession|ForEach-Object {@{id=[string]$_.LogonId;type=[int]$_.LogonType;authenticationPackage=[string]$_.AuthenticationPackage}})
    $gui=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$process.ParentProcessId)
    $guiOwner=Invoke-CimMethod -InputObject $gui -MethodName GetOwnerSid
    $guiLogs=@(Get-CimAssociatedInstance -InputObject $gui -Association Win32_SessionProcess -ResultClassName Win32_LogonSession|ForEach-Object {@{id=[string]$_.LogonId;type=[int]$_.LogonType}})
    $sessions=(& ($LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe') rdp-sessions $LabRoot)|ConvertFrom-Json
    $rdp=@($sessions|Where-Object {$_.Id -eq $i.processSessionId -and $_.User -ceq $owned.name -and $_.Protocol -eq 2 -and $_.State -eq 0})
    $primary=$i.primarySid -ceq $owned.sid -and $i.effectiveSid -ceq $owned.sid -and $i.primaryTokenType -eq 1 -and
        -not $i.system -and -not $i.administrator -and -not $i.elevated -and -not $i.restricted -and -not $i.threadImpersonating -and $i.integritySid -ceq 'S-1-16-8192'
    Assert-Vps 'real_active_rdp_primary_standard_user' ($primary -and $i.processSessionId -gt 0 -and $rdp.Count -eq 1 -and
        $owner.ReturnValue -eq 0 -and $owner.Sid -ceq $owned.sid -and @($logs|Where-Object {$_.type -eq 10 -and $_.id -ceq $i.logonIdDecimal}).Count -eq 1)
    Assert-Vps 'actual_gui_parent_same_user_and_session' ($gui.ExecutablePath -ceq ($script:Profile.publicRoot+'\RdpAccessWindow.exe') -and $gui.SessionId -eq $i.processSessionId -and $guiOwner.Sid -ceq $owned.sid)
    Assert-Vps 'gui_and_probe_share_remote_interactive_logon' (@($guiLogs|Where-Object {$_.type -eq 10 -and $_.id -ceq $i.logonIdDecimal}).Count -eq 1 -and
        $process.ExecutablePath -ceq ($script:Profile.publicRoot+'\Sikkerheit.WindowsSecurityProbe.exe') -and
        (Get-FileHash $process.ExecutablePath).Hash -ceq (Get-FileHash ($LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe')).Hash -and
        $process.CommandLine.Contains('standalone-user') -and $process.CommandLine.Contains($script:Profile.publicRoot+'\user-config.json'))
    Assert-Vps 'eight_real_access_denials' ($result.passed -and $result.access.checks.Count -eq 8 -and @($result.access.checks|Where-Object {-not $_.passed}).Count -eq 0)
    Assert-Vps 'users_and_rdp_users_only_no_admin' (@(Get-LocalGroupMember -SID 'S-1-5-32-545'|Where-Object {$_.SID.Value -ceq $owned.sid}).Count -eq 1 -and
        @(Get-LocalGroupMember -SID 'S-1-5-32-555'|Where-Object {$_.SID.Value -ceq $owned.sid}).Count -eq 1 -and @(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $owned.sid}).Count -eq 0)
    Initialize-LabSqlite ($LabRoot+'\payload\e_sqlite3.dll');$before=Get-Content ($LabRoot+'\material-before-user.json') -Raw|ConvertFrom-Json;$after=Get-VpsSnapshot
    Write-VpsJson 'material-after-user' $after
    Assert-Vps 'agent_pid_identity_cipher_key_preserved' ($before.pid -eq $after.pid -and $before.installationId -ceq $after.installationId -and $before.dpapiSha256 -ceq $after.dpapiSha256 -and $before.key.proofs[0].thumbprint -ceq $after.key.proofs[0].thumbprint -and $after.key.present -and $after.dpapiDecrypts)
    Write-VpsJson 'rdp-proof' @{passed=$true;checks=$script:Checks;result=$result;ownerSid=$owner.Sid;logs=$logs;sessions=@($sessions);guiPid=$gui.ProcessId;guiOwnerSid=$guiOwner.Sid;guiSessionId=$gui.SessionId;guiLogs=$guiLogs}
    Set-Content ($script:Profile.publicRoot+'\release.flag') 'owned release' -Encoding ASCII
 } else {
    if(Test-Path ($LabRoot+'\account-owned.json')){
        Invoke-SecurityProbe 'restore-rdp-console'
        . ($LabRoot+'\RdpFirstLogon.Common.ps1');Remove-OwnedRdpFirstLogonArtifacts
        Remove-StandaloneProfile;Invoke-SecurityProbe 'remove-standard-account'
    }
    if(Test-Path ($LabRoot+'\installation-owned.json')){
        if(Get-VpsService){[void](Assert-VpsService);Stop-Service Sikkerheit.Agent}
        Invoke-SecurityProbe 'standalone-material-cleanup'
        foreach($product in @(Read-LabProducts)){
            if($product.PSChildName -cne $script:Profile.productCode){throw 'Foreign MSI refused'}
            if((Invoke-LabMsi ('/x '+$product.PSChildName) ($LabRoot+'\uninstall.log')) -ne 0){throw 'Uninstall failed'}
        }
    }
    $public=$script:Profile.publicRoot
    if(Test-Path $public){
        if((Get-Content ($public+'\owner.txt') -Raw).Trim() -cne $script:Profile.identifier -or @(Get-ChildItem $public -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Foreign/linked fixture refused'}
        Remove-Item $public -Recurse -Force
    }
    Remove-Item ($LabRoot+'\rdp-credential.private.txt') -Force -ErrorAction SilentlyContinue
    Invoke-SecurityProbe 'standalone-postflight'
    Write-VpsJson 'rdp-cleanup' @{passed=$true;rebootPerformed=$false;existingUserLoggedOff=$false}
 }
 Write-VpsJson ('phase-'+$Phase) @{passed=$true;at=[DateTime]::UtcNow.ToString('o');checks=$script:Checks}
} catch {Write-VpsJson ('phase-'+$Phase) @{passed=$false;failure=$_.Exception.Message;at=[DateTime]::UtcNow.ToString('o');checks=$script:Checks};exit 1}
