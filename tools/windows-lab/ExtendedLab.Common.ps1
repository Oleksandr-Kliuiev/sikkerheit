# Helpers for the isolated ARM64 service/network lab; dot-source after MsiLab.Common.ps1.
function Read-ExtendedSnapshot {
    $dpapiDecrypts=$false
    if(Test-Path "$script:Data\enrollment.key.dpapi"){
        Add-Type -AssemblyName System.Security
        $clear=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$script:Data\enrollment.key.dpapi"),[Text.Encoding]::UTF8.GetBytes('sikkerheit-enrollment-key-v1'),[Security.Cryptography.DataProtectionScope]::LocalMachine)
        $dpapiDecrypts=([Text.Encoding]::UTF8.GetString($clear) -match '^sikk_[A-Za-z0-9_-]{43}$')
        [Array]::Clear($clear,0,$clear.Length)
    }
    $publicHash=$null
    $providerName=$null
    foreach($provider in @((New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'),[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider)){
        if([Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){
            $key=[Security.Cryptography.CngKey]::Open('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
            $hash=[Security.Cryptography.SHA256]::Create()
            try{$publicHash=([BitConverter]::ToString($hash.ComputeHash($key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)))).Replace('-','');$providerName=$provider.Provider}finally{$hash.Dispose();$key.Dispose()}
            break
        }
    }
    $service=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
    $kv=[MsiLabSqlite]::Execute("$script:Data\agent.db", "SELECT json_group_object(key,value) FROM kv WHERE key IN ('deviceId','state','lastAssignedSequence','lastScanAt','serviceStarts','lastCrashAt','lastAliveAt','running','backoffUntil','droppedBatchCount','rejectedBatchCount','keyProtection')")|ConvertFrom-Json
    $batches=[MsiLabSqlite]::Execute("$script:Data\agent.db", "SELECT json_group_array(json_object('scanId',scan_id,'sequence',sequence,'completedAt',completed_at,'hexBody',hex(body))) FROM (SELECT * FROM batch ORDER BY sequence)")|ConvertFrom-Json
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $summaries=@($batches|ForEach-Object {
            $hex=$_.hexBody
            $body=New-Object byte[] ($hex.Length/2)
            for($i=0;$i -lt $body.Length;$i++){$body[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
            [ordered]@{scanId=$_.scanId;sequence=$_.sequence;completedAt=$_.completedAt;bytes=$body.Length;sha256=([BitConverter]::ToString($sha.ComputeHash($body))).Replace('-','').ToLowerInvariant()}
        })
    }finally{$sha.Dispose()}
    [ordered]@{
        utc=[DateTime]::UtcNow.ToString('o');boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        serviceState=$service.State;pid=$service.ProcessId;startMode=$service.StartMode;account=$service.StartName;path=$service.PathName
        dpapiDecrypts=$dpapiDecrypts;publicKeyHash=$publicHash;keyProvider=$providerName
        installationId=([string](Get-Content "$script:Data\installation.id" -Raw)).Trim();state=$kv;batches=$summaries
        dpapiHash=if(Test-Path "$script:Data\enrollment.key.dpapi"){(Get-FileHash "$script:Data\enrollment.key.dpapi").Hash}else{$null}
    }
}
function Wait-ExtendedReady([int]$Seconds=150) {
    $deadline=(Get-Date).AddSeconds($Seconds)
    do {
        $s=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
        if($s.State -eq 'Running' -and (Test-Path "$script:Data\installation.id")){return $s}
        Start-Sleep -Seconds 1
    }while((Get-Date) -lt $deadline)
    throw 'Agent did not reach Running before deadline'
}
function Set-ExtendedOrigin([string]$Proxy='') {
    Stop-Service Sikkerheit.Agent
    $path='"'+$script:Install+'\Sikkerheit.Agent.exe" "--Agent:ServerUrl=https://192.168.32.1:55443" "--Agent:Proxy='+$Proxy+'"'
    $s=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
    $change=Invoke-CimMethod -InputObject $s -MethodName Change -Arguments @{PathName=$path}
    if($change.ReturnValue -ne 0){throw 'Cannot change owned lab service path'}
    Start-Service Sikkerheit.Agent
    Wait-ExtendedReady|Out-Null
}
function Reset-ExtendedCheckIn {
    Stop-Service Sikkerheit.Agent
    [void][MsiLabSqlite]::Execute("$script:Data\agent.db", "DELETE FROM kv WHERE key IN ('lastCheckInAt','backoffUntil','backoffReturn','backoffFailures','backoffOperation'); UPDATE kv SET value='Active' WHERE key='state'")
    Start-Service Sikkerheit.Agent
    Wait-ExtendedReady|Out-Null
}
