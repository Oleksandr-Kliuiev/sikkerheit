#Requires -Version 5.1
# Fixed actions on one explicitly owned fixture. No reboot or global ExecutionPolicy changes.
function Invoke-SecurityProbe([string]$Mode,[string[]]$Extra=@()) {
    & ($script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe') $Mode $script:LabRoot @Extra *> ($script:LabRoot+'\probe-'+$Mode+'.private.log')
    if($LASTEXITCODE -ne 0){throw ('Native fixture failed: '+$Mode+'; inspect owned log')}
}
function Start-SecurityProcess([string]$Mode) {
    $exe=$script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe'
    Start-Process -FilePath $exe -ArgumentList ($Mode+' "'+$script:LabRoot+'"') -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput ($script:LabRoot+'\'+$Mode+'.stdout.private.log') -RedirectStandardError ($script:LabRoot+'\'+$Mode+'.stderr.private.log')
}
function Stop-SecurityProcess($Process,[string]$Mode) {
    if(-not $Process){return}
    if($Process.HasExited){return}
    Set-Content -LiteralPath ($script:LabRoot+'\stop-'+$(if($Mode -eq 'api'){'api'}else{'com'})+'.flag') -Value 'owned cleanup' -Encoding ASCII
    if(-not $Process.WaitForExit(5000)){
        $live=Get-CimInstance Win32_Process -Filter ('ProcessId='+$Process.Id)
        if($live.ExecutablePath -cne ($script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe') -or $live.CommandLine -notlike ('*'+$Mode+'*'+$script:LabRoot+'*')){throw 'Foreign fixture PID refused'}
        Stop-Process -Id $Process.Id -Force
        if(-not $Process.WaitForExit(5000)){throw 'Own fixture process remains'}
    }
}
function Get-SecurityBaseline {
    $base=Get-TailscaleLabBaseline
    $base.serve=((& 'C:\Program Files\Tailscale\tailscale.exe' serve status --json)|ConvertFrom-Json|ConvertTo-Json -Depth 30 -Compress)
    $base.localUsers=@(Get-LocalUser|Sort-Object SID|ForEach-Object {@{sid=$_.SID.Value;enabled=$_.Enabled}})
    $base.hostsSha256=(Get-FileHash ($env:SystemRoot+'\System32\drivers\etc\hosts')).Hash.ToLowerInvariant()
    $base.firewallRules=@(Get-NetFirewallRule -PolicyStore ActiveStore|Sort-Object Name|ForEach-Object {
        @{name=$_.Name;enabled=$_.Enabled.ToString();direction=$_.Direction.ToString();action=$_.Action.ToString();profile=$_.Profile.ToString();source=$_.PolicyStoreSourceType.ToString()}
    })
    return $base
}
function Add-SecurityHost {
    if(-not $script:Profile.externalLabHttps){return}
    $hostName=([Uri]$script:Profile.origin).DnsSafeHost
    if($hostName -cne 'macbook-pro-oleksandr.tail12766b.ts.net' -or $script:Profile.localHttpsAddress -cne '100.121.205.38'){throw 'Only owned Mac fixture host allowed'}
    $path=$env:SystemRoot+'\System32\drivers\etc\hosts'
    $before=[IO.File]::ReadAllBytes($path)
    $addresses=@([Net.Dns]::GetHostAddresses($hostName)|ForEach-Object {$_.IPAddressToString})
    if($addresses.Count -eq 1 -and $addresses[0] -ceq $script:Profile.localHttpsAddress){
        Write-VpsJson 'hosts-existing' @{unchanged=$true;addressVerified=$true};return
    }
    if([Text.Encoding]::UTF8.GetString($before) -match [regex]::Escape($hostName)){throw 'Existing host mapping refused'}
    [IO.File]::WriteAllBytes(($script:LabRoot+'\hosts-before.private.bin'),$before)
    $beforeHash=(Get-FileHash $path).Hash.ToLowerInvariant()
    $line="`r`n"+$script:Profile.localHttpsAddress+' '+$hostName+' # SikkerheitLab '+$script:Profile.identifier+"`r`n"
    [IO.File]::WriteAllBytes($path,($before+[Text.Encoding]::ASCII.GetBytes($line)))
    Write-VpsJson 'hosts-owned' @{beforeSha256=$beforeHash;appliedSha256=(Get-FileHash $path).Hash.ToLowerInvariant();host=$hostName;address=$script:Profile.localHttpsAddress}
    if(@([Net.Dns]::GetHostAddresses($hostName)|Where-Object {$_.IPAddressToString -ceq $script:Profile.localHttpsAddress}).Count -ne 1){throw 'Owned hosts mapping unresolved'}
}
function Restore-SecurityHost {
    $receipt=$script:LabRoot+'\hosts-owned.json'
    if(-not(Test-Path $receipt)){return}
    $owned=Get-Content $receipt -Raw|ConvertFrom-Json
    $path=$env:SystemRoot+'\System32\drivers\etc\hosts'
    if((Get-FileHash $path).Hash.ToLowerInvariant() -cne $owned.appliedSha256){throw 'Hosts drift: preserving unrelated changes'}
    $backup=$script:LabRoot+'\hosts-before.private.bin'
    if((Get-FileHash $backup).Hash.ToLowerInvariant() -cne $owned.beforeSha256){throw 'Hosts rollback SHA mismatch'}
    [IO.File]::WriteAllBytes($path,[IO.File]::ReadAllBytes($backup))
    if((Get-FileHash $path).Hash.ToLowerInvariant() -cne $owned.beforeSha256){throw 'Hosts restoration failed'}
    Write-VpsJson 'hosts-restored' @{passed=$true;originalBytesRestored=$true}
}
function Assert-OwnFaultService {
    $svc=Get-CimInstance Win32_Service -Filter ("Name='"+$script:FaultName+"'")
    if($svc -and ($svc.StartName -ne 'LocalSystem' -or $svc.PathName -cne ('"'+$script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe" fault-service "'+$script:LabRoot+'"'))){throw 'Foreign fault service refused'}
    return $svc
}
function Remove-OwnClsid {
    if(-not $script:ClsidOwned){return}
    $path='HKLM:\SOFTWARE\Classes\CLSID\'+$script:Profile.faultClsid.ToString('B')
    if(Test-Path -LiteralPath $path){
        $command=(Get-Item -LiteralPath ($path+'\LocalServer32')).GetValue('')
        if($command -cne ('"'+$script:LabRoot+'\probe\Sikkerheit.WindowsSecurityProbe.exe" com-server "'+$script:LabRoot+'"')){throw 'Own CLSID changed; preserve unrelated data'}
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}
