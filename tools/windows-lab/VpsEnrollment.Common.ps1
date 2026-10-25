#Requires -Version 5.1
# Only fixed operations on the clean, owned installed-agent laboratory.
function Write-VpsJson([string]$Name, $Value) {
    $path=Join-Path $script:LabRoot ($Name+'.json')
    $temp=$path+'.tmp'
    $Value|ConvertTo-Json -Depth 20|Set-Content -LiteralPath $temp -Encoding UTF8
    Move-Item -LiteralPath $temp -Destination $path -Force
}
function Assert-Vps([string]$Name,[bool]$Condition) {
    if(-not $Condition){throw ('Failed check: '+$Name)}
    $script:Checks.Add([ordered]@{name=$Name;passed=$true})
}
function Wait-Vps([string]$Label,[scriptblock]$Predicate,[int]$Seconds=240) {
    $until=(Get-Date).AddSeconds($Seconds)
    do {
        if(& $Predicate){return}
        if((Get-Date) -gt $script:LabDeadline){throw 'Global lab deadline exceeded'}
        Start-Sleep -Seconds 1
    }while((Get-Date) -lt $until)
    throw ('Timeout: '+$Label)
}
function Wait-VpsControl([string]$Name,[int]$Seconds=600) {
    Wait-Vps ('operator '+$Name) {
        $path=Join-Path $script:LabRoot ('control\'+$Name+'.json')
        if(-not(Test-Path -LiteralPath $path)){return $false}
        if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked control refused'}
        $value=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
        if($value.identifier -ne $script:Profile.identifier -or $value.command -ne $Name){throw 'Control identity mismatch'}
        return $true
    } $Seconds
}
function Get-VpsService {Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"}
function Assert-VpsService {
    $service=Get-VpsService
    if(-not $service -or $service.StartName -ne 'LocalSystem' -or $service.StartMode -ne 'Auto'){throw 'Owned automatic SYSTEM service required'}
    $expected='"'+$script:Install+'\Sikkerheit.Agent.exe" "--Agent:ServerUrl='+$script:Profile.origin.TrimEnd('/')+'" "--Agent:Proxy="'
    if($service.PathName -cne $expected){throw 'Unexpected service payload/origin'}
    $payload=if($script:ExpectedPayload){$script:ExpectedPayload}else{$script:LabRoot+'\payload'}
    foreach($file in @('Sikkerheit.Agent.exe','Sikkerheit.Agent.dll','Sikkerheit.Agent.Collectors.dll','Sikkerheit.Contracts.dll')){
        if((Get-FileHash ($script:Install+'\'+$file)).Hash -ne (Get-FileHash ($payload+'\'+$file)).Hash){throw 'Installed payload SHA mismatch'}
    }
    return $service
}
function Get-VpsKeyProof {
    $found=@()
    foreach($provider in @((New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'),[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider)){
        if(-not [Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){continue}
        try{$key=[Security.Cryptography.CngKey]::Open('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)}
        catch {
            if(-not [Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){continue}
            throw
        }
        $sha=[Security.Cryptography.SHA256]::Create()
        try {
            $blob=$key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
            if($blob.Length -ne 72 -or [BitConverter]::ToInt32($blob,4) -ne 32){throw 'P-256 public blob expected'}
            $x=[Convert]::ToBase64String($blob[8..39]).TrimEnd('=').Replace('+','-').Replace('/','_')
            $y=[Convert]::ToBase64String($blob[40..71]).TrimEnd('=').Replace('+','-').Replace('/','_')
            $canonical='{"crv":"P-256","kty":"EC","x":"'+$x+'","y":"'+$y+'"}'
            $thumb=[Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))).TrimEnd('=').Replace('+','-').Replace('/','_')
            $found+= [ordered]@{provider=$provider.Provider;thumbprint=$thumb;publicBlobSha256=([BitConverter]::ToString($sha.ComputeHash($blob))).Replace('-','').ToLowerInvariant();exportPolicy=$key.ExportPolicy.ToString()}
        }finally{$sha.Dispose();$key.Dispose()}
    }
    if($found.Count -gt 1){throw 'Ambiguous default device key providers'}
    return [ordered]@{present=($found.Count -eq 1);proofs=$found}
}
function Remove-VpsOwnedKey {
    if(-not $script:KeyOwned){return}
    foreach($provider in @((New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'),[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider)){
        if([Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){
            $key=[Security.Cryptography.CngKey]::Open('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
            try{$key.Delete();$script:CleanupFallback=$true}finally{$key.Dispose()}
        }
    }
}
function Get-VpsCipherProof {
    $path=Join-Path $script:Data 'enrollment.key.dpapi'
    $blob=$null
    try{if(Test-Path -LiteralPath $path){$blob=[IO.File]::ReadAllBytes($path)}}catch [IO.FileNotFoundException]{}
    if($null -eq $blob){return [ordered]@{decrypts=$false;sha256=$null}}
    $plain=[Security.Cryptography.ProtectedData]::Unprotect($blob,[Text.Encoding]::UTF8.GetBytes('sikkerheit-enrollment-key-v1'),[Security.Cryptography.DataProtectionScope]::LocalMachine)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [ordered]@{decrypts=([Text.Encoding]::UTF8.GetString($plain) -cmatch '^sikk_[A-Za-z0-9_-]{43}$');sha256=([BitConverter]::ToString($sha.ComputeHash($blob))).Replace('-','').ToLowerInvariant()}}
    finally{[Array]::Clear($plain,0,$plain.Length);$sha.Dispose()}
}
function Get-VpsSnapshot {
    $service=Get-VpsService
    $values=[MsiLabSqlite]::Execute(($script:Data+'\agent.db'),"SELECT json_group_object(key,value) FROM kv WHERE key IN ('deviceId','state','configuration','lastAssignedSequence','lastScanAt','lastCheckInAt','serviceStarts','lastCrashAt','lastAliveAt','running','droppedBatchCount','rejectedBatchCount','keyProtection')")|ConvertFrom-Json
    $count=[int][MsiLabSqlite]::Execute(($script:Data+'\agent.db'),'SELECT count(*) FROM batch')
    $cipher=Get-VpsCipherProof
    return [ordered]@{utc=[DateTime]::UtcNow.ToString('o');pid=$service.ProcessId;serviceState=$service.State;serviceAccount=$service.StartName;
        installationId=([string](Get-Content ($script:Data+'\installation.id') -Raw)).Trim();state=$values;queuedBatches=$count;
        configuration=if($values.configuration){$values.configuration|ConvertFrom-Json}else{$null};key=(Get-VpsKeyProof);
        dpapiDecrypts=$cipher.decrypts;dpapiSha256=$cipher.sha256}
}
function Write-VpsCheckpoint([string]$Phase,$Snapshot=$null) {
    Write-VpsJson 'checkpoint' ([ordered]@{identifier=$script:Profile.identifier;phase=$Phase;sid='S-1-5-18';snapshot=$Snapshot;at=[DateTime]::UtcNow.ToString('o')})
}
function Test-VpsDelivery([int]$Sequence) {
    $s=Get-VpsSnapshot
    return $s.state.state -eq 'Active' -and [int]$s.state.lastAssignedSequence -eq $Sequence -and $s.queuedBatches -eq 0 -and
        [int]$s.state.rejectedBatchCount -eq 0 -and [int]$s.state.droppedBatchCount -eq 0
}
function Reset-VpsDue([switch]$Scan) {
    [void](Assert-VpsService)
    Stop-Service Sikkerheit.Agent
    $sql="DELETE FROM kv WHERE key='lastCheckInAt'"
    if($Scan){$sql+=" OR key='lastScanAt'"}
    [void][MsiLabSqlite]::Execute(($script:Data+'\agent.db'),$sql)
    Start-Service Sikkerheit.Agent
    [void](Wait-LabAgent)
}
