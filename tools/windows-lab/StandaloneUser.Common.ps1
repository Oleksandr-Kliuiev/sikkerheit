#Requires -Version 5.1
function Get-StandaloneBaseline {
    $base=Get-SecurityBaseline
    $base.administrators=@(Get-LocalGroupMember -SID 'S-1-5-32-544'|ForEach-Object {$_.SID.Value}|Sort-Object)
    $base.usersGroup=@(Get-LocalGroupMember -SID 'S-1-5-32-545'|ForEach-Object {$_.SID.Value}|Sort-Object)
    $base.profiles=@(Get-CimInstance Win32_UserProfile|Sort-Object SID|Select-Object SID,LocalPath,Special)
    return $base
}
function Read-StandaloneSession([string]$Name) {
    $resultPath=$script:Profile.publicRoot+'\results\user-result.json'
    Wait-Vps 'standard user result' {Test-Path $resultPath} 45
    $result=[IO.File]::ReadAllText($resultPath)|ConvertFrom-Json
    $owned=[IO.File]::ReadAllText($script:LabRoot+'\account-owned.json')|ConvertFrom-Json
    $identity=$result.identity
    $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$identity.pid)
    if(-not $process){throw 'Separate user process exited before independent verification'}
    $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
    $sessions=@(Get-CimAssociatedInstance -InputObject $process -Association Win32_SessionProcess -ResultClassName Win32_LogonSession|ForEach-Object {
        @{id=[string]$_.LogonId;type=[int]$_.LogonType;authenticationPackage=[string]$_.AuthenticationPackage}
    })
    $matching=@($sessions|Where-Object {$_.id -ceq $identity.logonIdDecimal -and $_.type -eq 4})
    $publicExe=$script:Profile.publicRoot+'\Sikkerheit.WindowsSecurityProbe.exe'
    $identityGood=$identity.primarySid -ceq $owned.sid -and $identity.effectiveSid -ceq $owned.sid -and $owned.sid -cne $script:Profile.operatorSid -and
        -not $identity.system -and -not $identity.administrator -and -not $identity.elevated -and -not $identity.restricted -and
        -not $identity.threadImpersonating -and $identity.primaryTokenType -eq 1 -and $identity.integritySid -ceq 'S-1-16-8192' -and
        $identity.logonIdHex -cne '00000000000003e7' -and $identity.logonIdHex -cne $script:Profile.operatorLogonIdHex
    $processGood=$owner.ReturnValue -eq 0 -and $owner.Sid -ceq $owned.sid -and $process.ExecutablePath -ceq $publicExe -and
        $process.CommandLine.Contains('standalone-user') -and (Get-FileHash $publicExe).Hash -ceq (Get-FileHash ($script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe')).Hash
    $member=@(Get-LocalGroupMember -SID 'S-1-5-32-545'|Where-Object {$_.SID.Value -ceq $owned.sid})
    $admin=@(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID.Value -ceq $owned.sid})
    $proof=@{passed=($result.passed -and $identityGood -and $processGood -and $matching.Count -eq 1 -and $member.Count -eq 1 -and $admin.Count -eq 0);
        result=$result;accountSid=$owned.sid;process=@{pid=$process.ProcessId;parentPid=$process.ParentProcessId;ownerSid=$owner.Sid;executable=$process.ExecutablePath};
        sessions=$sessions;usersMembership=($member.Count -eq 1);administratorsMembership=($admin.Count -ne 0)}
    Write-VpsJson $Name $proof
    Assert-Vps ($Name+'_genuine_primary_batch_logon') $proof.passed
    return $proof
}
function Finish-StandaloneRun([string]$Name) {
    Set-Content ($script:Profile.publicRoot+'\release.flag') 'owned release' -Encoding ASCII
    $taskName='Sikkerheit-Standalone-'+$script:Profile.identifier
    Wait-Vps 'own user task completion' {(Get-ScheduledTask $taskName).State -ne 'Running'} 30
    $info=Get-ScheduledTaskInfo $taskName
    Assert-Vps ($Name+'_user_process_exit_zero') ($info.LastTaskResult -eq 0)
    Write-VpsJson ($Name+'-task-result') @{exitCode=$info.LastTaskResult;task=$taskName}
    Remove-Item ($script:Profile.publicRoot+'\results\user-result.json') -Force
    Remove-Item ($script:Profile.publicRoot+'\release.flag') -Force
}
function Remove-StandaloneProfile {
    $file=$script:LabRoot+'\account-owned.json';if(-not(Test-Path $file)){return}
    $owned=[IO.File]::ReadAllText($file)|ConvertFrom-Json
    # This SID was created for this run; never stop an existing user's process.
    foreach($process in @(Get-CimInstance Win32_Process)){
        $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction SilentlyContinue
        if($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $owned.sid){Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue}
    }
    Invoke-SecurityProbe 'remove-standard-profile'
    if(Get-CimInstance Win32_UserProfile -Filter ("SID='"+$owned.sid+"'")){throw 'Own profile registration remains'}
}
