#Requires -Version 5.1
# Explicitly owner-authorized disposable ARM64 VM. Real MSI/service/HTTPS; no Azure/M365/Atera.
param([Parameter(Mandatory=$true)][string]$LabRoot,[Parameter(Mandatory=$true)][string]$Scenario,[Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'MsiLab.Common.ps1')
. (Join-Path $PSScriptRoot 'ExtendedLab.Common.ps1')
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $env:PROCESSOR_ARCHITECTURE -ne 'ARM64'){throw 'Native ARM64 LocalSystem required'}
$script:Install=Join-Path $env:ProgramFiles 'Sikkerheit\Agent'
$script:Data=Join-Path $env:ProgramData 'Sikkerheit\Agent'
$msiRoot=if(Test-Path (Join-Path $LabRoot 'msi-root.txt')){([string](Get-Content (Join-Path $LabRoot 'msi-root.txt') -Raw)).Trim()}else{'C:\ProgramData\SikkerheitLabAccess\msi'}
if($msiRoot -notlike 'C:\ProgramData\SikkerheitLabAccess\*'){throw 'Protected MSI lab root required'}
$ownership=Join-Path $LabRoot 'owned.json'
$result=[ordered]@{scenario=$Scenario;startedAt=[DateTime]::UtcNow.ToString('o');passed=$false;account='LocalSystem';architecture='ARM64'}
try {
    Initialize-LabSqlite (Join-Path $msiRoot 'releases\0.3.3\publish\e_sqlite3.dll')
    if($Scenario -eq 'Setup'){
        if((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Test-Path $script:Data) -or (Test-Path $ownership)){throw 'Clean lab required; existing service/data will not be touched'}
        foreach($provider in @([Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,(New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'))){
            if([Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){throw 'Existing device key; no changes made'}
        }
        $cert=New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $LabRoot 'lab-ca.cer')
        $store=New-Object Security.Cryptography.X509Certificates.X509Store 'Root','LocalMachine'
        $store.Open('ReadWrite')
        try {
            if(@($store.Certificates|Where-Object Thumbprint -eq $cert.Thumbprint).Count){throw 'Lab CA already trusted; ownership ambiguous'}
            [ordered]@{marker='SikkerheitExtendedLab-v1';createdAt=[DateTime]::UtcNow.ToString('o');caThumbprint=$cert.Thumbprint;keyOwned=$true}|ConvertTo-Json|Set-Content $ownership -Encoding UTF8
            $store.Add($cert)
        }finally{$store.Close()}
        $code=Invoke-LabMsi ('/i "'+$msiRoot+'\Sikkerheit.Agent-0.3.3-arm64.msi"') (Join-Path $OutputDirectory 'install.log')
        if($code -notin @(0,3010)){throw "MSI install failed: $code"}
        Wait-ExtendedReady|Out-Null
        Stop-Service Sikkerheit.Agent
        Move-Item (Join-Path $LabRoot 'enrollment.key') (Join-Path $script:Data 'enrollment.key')
        Start-Service Sikkerheit.Agent
        Wait-ExtendedReady|Out-Null
        Set-ExtendedOrigin
        $deadline=(Get-Date).AddMinutes(3)
        do {
            Start-Sleep -Seconds 3
            $snapshot=Read-ExtendedSnapshot
            if((Get-Date) -gt $deadline){throw 'Actual enrollment/check-in did not complete'}
        }until($snapshot.state.deviceId -and $snapshot.state.state -eq 'Active')
        $result.msiExitCode=$code
        $result.snapshot=$snapshot
        $owned=Get-Content $ownership -Raw|ConvertFrom-Json
        $owned|Add-Member -NotePropertyName installationId -NotePropertyValue $snapshot.installationId -Force
        $owned|Add-Member -NotePropertyName publicKeyHash -NotePropertyValue $snapshot.publicKeyHash -Force
        $owned|ConvertTo-Json|Set-Content $ownership -Encoding UTF8
        $result.caThumbprint=$cert.Thumbprint
    }elseif($Scenario -eq 'FinalState'){
        $cert=New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $LabRoot 'lab-ca.cer')
        $store=New-Object Security.Cryptography.X509Certificates.X509Store 'Root','LocalMachine';$store.Open('ReadOnly')
        try{$trusted=@($store.Certificates|Where-Object Thumbprint -eq $cert.Thumbprint).Count -gt 0}finally{$store.Close()}
        $keys=@(foreach($provider in @([Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,(New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'))){
            [Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
        })
        $ssh=Get-ScheduledTask -TaskName Sikkerheit-Lab-SSH-Server
        $user=Get-LocalUser sikkerheitlab
        $checks=[ordered]@{
            serviceAbsent=(-not [bool](Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue))
            programAbsent=(-not (Test-Path $script:Install))
            dataAbsent=(-not (Test-Path $script:Data))
            msiProductAbsent=((Read-LabProducts).Count -eq 0)
            cngKeysAbsent=(-not ($keys -contains $true))
            temporaryCaAbsent=(-not $trusted)
            wakeTaskAbsent=(-not [bool](Get-ScheduledTask -TaskName Sikkerheit-Extended-Wake-20261018 -ErrorAction SilentlyContinue))
            labKeyInputAbsent=(-not (Test-Path (Join-Path $LabRoot 'enrollment.key')))
            sshStillPersistent=($ssh.State -eq 'Running' -and $ssh.Settings.ExecutionTimeLimit -eq 'PT0S' -and $null -eq $user.AccountExpires -and $null -eq $user.PasswordExpires -and -not [bool](Get-ScheduledTask -TaskName Sikkerheit-Lab-SSH-Expire -ErrorAction SilentlyContinue))
        }
        $result.checks=$checks
        if(@($checks.Values|Where-Object {$_ -ne $true}).Count){throw 'Final lab cleanup verification failed'}
    }else{
        $owned=Get-Content $ownership -Raw|ConvertFrom-Json
        if($owned.marker -ne 'SikkerheitExtendedLab-v1'){throw 'Lab ownership missing'}
        # A different installation must never be removed or reconfigured by this lab.
        $currentId=([string](Get-Content "$script:Data\installation.id" -Raw)).Trim()
        $original=@(Get-ChildItem $LabRoot -Directory -Filter 'Setup-*'|Sort-Object Name|ForEach-Object {
            $file=Join-Path $_.FullName 'result.json'
            if(Test-Path $file){$entry=Get-Content $file -Raw|ConvertFrom-Json;if($entry.passed){$entry}}
        }|Select-Object -First 1)
        if($original.Count -ne 1 -or $original[0].snapshot.installationId -ne $currentId -or ($owned.installationId -and $owned.installationId -ne $currentId)){throw 'Owned installation changed; no changes made'}
        switch($Scenario){
            'Inspect' {$result.snapshot=Read-ExtendedSnapshot}
            'NativeTests' {
                $transport=Get-Content (Join-Path $LabRoot 'test-transport.json') -Raw|ConvertFrom-Json
                $zip=Join-Path $LabRoot 'agent-tests.zip'
                if((Get-FileHash $zip).Hash.ToLowerInvariant() -ne $transport.zipSha256){throw 'Test payload transport mismatch'}
                $directory=Join-Path $LabRoot 'agent-tests'
                if(-not (Test-Path $directory)){
                    Add-Type -AssemblyName System.IO.Compression.FileSystem
                    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$directory)
                }
                foreach($file in $transport.files.PSObject.Properties){if((Get-FileHash (Join-Path $directory $file.Name)).Hash.ToLowerInvariant() -ne $file.Value){throw 'Test payload file mismatch'}}
                $start=New-Object Diagnostics.ProcessStartInfo
                $start.FileName=Join-Path $directory 'Sikkerheit.Agent.Tests.exe'
                $start.Arguments='-noColor -reporter verbose -result-xml "'+(Join-Path $OutputDirectory 'native-tests.xml')+'"'
                $start.UseShellExecute=$false
                $process=[Diagnostics.Process]::Start($start)
                try{if(-not $process.WaitForExit(180000)){throw 'Native tests timed out'};if($process.ExitCode -ne 0){throw 'Native tests failed'}}finally{$process.Dispose()}
                [xml]$xml=Get-Content (Join-Path $OutputDirectory 'native-tests.xml')
                $assembly=$xml.assemblies.assembly
                if([int]$assembly.failed -or [int]$assembly.errors -or [int]$assembly.skipped -or [int]$assembly.'not-run'){throw 'Native tests have failures or skips'}
                $result.tests=[ordered]@{total=[int]$assembly.total;passed=[int]$assembly.passed;failed=[int]$assembly.failed;skipped=[int]$assembly.skipped;seconds=[double]$assembly.time}
            }

            'CheckIn' {Reset-ExtendedCheckIn;Start-Sleep -Seconds 20;$result.snapshot=Read-ExtendedSnapshot}
            'OfflineCollect' {
                Stop-Service Sikkerheit.Agent
                [void][MsiLabSqlite]::Execute("$script:Data\agent.db", "UPDATE kv SET value='2000-01-01T00:00:00.0000000Z' WHERE key='lastScanAt'; DELETE FROM kv WHERE key IN ('backoffUntil','backoffReturn','backoffFailures','backoffOperation'); UPDATE kv SET value='Active' WHERE key='state'")
                Start-Service Sikkerheit.Agent
                Wait-ExtendedReady|Out-Null
                Start-Sleep -Seconds 22
                $result.scheduleAcceleratedByLab=$true
                $result.snapshot=Read-ExtendedSnapshot
                if(@($result.snapshot.batches).Count -lt 1 -or $result.snapshot.state.state -ne 'Backoff'){throw 'Offline scan was not durably buffered with transport backoff'}
            }

            'Proxy' {Set-ExtendedOrigin 'http://192.168.32.1:55445';Reset-ExtendedCheckIn;Start-Sleep -Seconds 20;$result.snapshot=Read-ExtendedSnapshot}
            'Direct' {Set-ExtendedOrigin;Reset-ExtendedCheckIn;Start-Sleep -Seconds 20;$result.snapshot=Read-ExtendedSnapshot}
            'Pause' {Stop-Service Sikkerheit.Agent;$result.snapshot=Read-ExtendedSnapshot}
            'Start' {Start-Service Sikkerheit.Agent;Wait-ExtendedReady|Out-Null;Start-Sleep -Seconds 18;$result.snapshot=Read-ExtendedSnapshot}
            'Crash' {
                $before=Read-ExtendedSnapshot
                Stop-Process -Id $before.pid -Force
                $deadline=(Get-Date).AddSeconds(110)
                do {
                    Start-Sleep -Seconds 2
                    $s=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
                    if((Get-Date) -gt $deadline){throw 'SCM did not restart crashed service'}
                }until($s.State -eq 'Running' -and $s.ProcessId -ne $before.pid)
                Start-Sleep -Seconds 5
                $after=Read-ExtendedSnapshot
                if($after.installationId -ne $before.installationId -or $after.state.deviceId -ne $before.state.deviceId -or -not $after.state.lastCrashAt -or [int]$after.state.serviceStarts -le [int]$before.state.serviceStarts){throw 'Recovery state continuity failed'}
                $result.before=$before;$result.after=$after
                $result.recoverySeconds=([DateTime]::Parse($after.utc)-[DateTime]::Parse($before.utc)).TotalSeconds
                $result.events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=[DateTime]::Parse($before.utc)}|Where-Object {$_.Message -like '*Sikkerheit*'}|Select-Object Id,TimeCreated,Message)
            }
            'NetworkProbe' {
                $start=New-Object Diagnostics.ProcessStartInfo
                $start.FileName='C:\ProgramData\SikkerheitLabAccess\msi\dotnet\dotnet.exe'
                $start.Arguments='"'+(Join-Path $LabRoot 'probe\NetworkProbe.dll')+'" "'+$script:Install+'" "'+$LabRoot+'"'
                $start.UseShellExecute=$false
                $process=[Diagnostics.Process]::Start($start)
                try{if(-not $process.WaitForExit(180000)){throw 'Network probe timed out'};if($process.ExitCode -ne 0){throw 'Network probe failed'}}finally{$process.Dispose()}
                $result.probes=Get-Content (Join-Path $LabRoot 'network-probes.json') -Raw|ConvertFrom-Json
            }
            'BeforePower' {$result.snapshot=Read-ExtendedSnapshot;$result.snapshot|ConvertTo-Json -Depth 6|Set-Content (Join-Path $LabRoot 'before-power.json') -Encoding UTF8}
            'AfterPower' {
                $before=Get-Content (Join-Path $LabRoot 'before-power.json') -Raw|ConvertFrom-Json
                Wait-ExtendedReady|Out-Null
                $after=Read-ExtendedSnapshot
                if($after.installationId -ne $before.installationId -or $after.state.deviceId -ne $before.state.deviceId -or $after.dpapiHash -ne $before.dpapiHash -or -not $after.dpapiDecrypts -or $after.publicKeyHash -ne $before.publicKeyHash){throw 'Power transition lost identity or protected enrollment'}
                $oldBatches=@($before.batches|ForEach-Object {$_.scanId+':'+$_.sha256})
                $newBatches=@($after.batches|ForEach-Object {$_.scanId+':'+$_.sha256})
                if(($oldBatches -join ',') -ne ($newBatches -join ',')){throw 'Power transition changed offline queue bytes/order'}
                $result.before=$before;$result.after=$after;$result.queueBytesAndOrderPreserved=$true
                $result.events=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=[DateTime]::Parse($before.utc);EndTime=(Get-Date)} -ErrorAction SilentlyContinue|Where-Object {$_.Id -in @(1,12,13,42,107,6005,6006,7036)}|Select-Object Id,ProviderName,TimeCreated,Message)
            }
            'Cleanup' {
                $code=Invoke-LabMsi ('/x "'+$msiRoot+'\Sikkerheit.Agent-0.3.3-arm64.msi"') (Join-Path $OutputDirectory 'uninstall.log')
                if($code -notin @(0,3010)){throw "Uninstall failed: $code"}
                foreach($provider in @([Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,(New-Object Security.Cryptography.CngProvider 'Microsoft Platform Crypto Provider'))){
                    if([Security.Cryptography.CngKey]::Exists('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)){
                        $key=[Security.Cryptography.CngKey]::Open('Sikkerheit.Agent.DeviceKey',$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
                        try{$key.Delete()}finally{$key.Dispose()}
                    }
                }
                $store=New-Object Security.Cryptography.X509Certificates.X509Store 'Root','LocalMachine';$store.Open('ReadWrite')
                try{$store.Certificates|Where-Object Thumbprint -eq $owned.caThumbprint|ForEach-Object {$store.Remove($_)}}finally{$store.Close()}
                Remove-Item $ownership
                if((Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Test-Path $script:Data) -or (Test-Path $script:Install)){throw 'Service/data cleanup incomplete'}
                $result.msiExitCode=$code;$result.cleanup=$true
            }
            default {throw 'Unknown scenario'}
        }
    }
    $result.passed=$true
}catch{$result.error=$_.Exception.Message;throw}finally{
    $result.completedAt=[DateTime]::UtcNow.ToString('o')
    $result|ConvertTo-Json -Depth 10|Set-Content (Join-Path $OutputDirectory 'result.json') -Encoding UTF8
}
