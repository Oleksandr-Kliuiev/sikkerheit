#Requires -Version 5.1
#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][string]$LabRoot)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root=[IO.Path]::GetFullPath($LabRoot)
if($root -notmatch '^C:\\ProgramData\\SikkerheitLabAccess\\hardening-ref-[a-f0-9]{32}$'){throw 'owned_reference_root_required'}
foreach($path in @($root,(Split-Path $root))){
    if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse_root_rejected'}
}
$receipt=[ordered]@{schemaVersion='sikkerheit-hardening-reference-native-v1';passed=$false;pid=$PID;
    startedAt=[DateTime]::UtcNow.ToString('o');assessmentApplied=$false;machineSettingsChanged=$null}
$previousTemp=$env:TEMP
$previousTmp=$env:TMP
$before=$null
function Get-ReferenceBaseline([string]$Label){
    $auditFile=Join-Path $root ($Label+'-audit.csv')
    & "$env:SystemRoot\System32\auditpol.exe" /backup "/file:$auditFile" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'audit_baseline_unavailable'}
    $registry=[ordered]@{}
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try{
        foreach($entry in @(
            @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','InactivityTimeoutSecs'),
            @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA'),
            @('SYSTEM\CurrentControlSet\Services\MrxSmb10','Start'),
            @('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','SMB1'),
            @('SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL'))){
            $key=$base.OpenSubKey($entry[0])
            try{$registry[$entry[0]+'\'+$entry[1]]=if($key){$key.GetValue($entry[1],$null)}else{$null}}
            finally{if($key){$key.Dispose()}}
        }
    }finally{$base.Dispose()}
    $svc=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
    $agent=[ordered]@{state=$svc.State;startMode=$svc.StartMode;pid=$svc.ProcessId;files=[ordered]@{}}
    foreach($name in @('Sikkerheit.Agent.dll','Sikkerheit.Agent.Collectors.dll','Sikkerheit.Contracts.dll')){
        $file=Join-Path 'C:\Program Files\Sikkerheit\Agent' $name
        $agent.files[$name]=if(Test-Path -LiteralPath $file){(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()}else{$null}
    }
    [ordered]@{registry=$registry;agent=$agent;auditSha256=(Get-FileHash $auditFile -Algorithm SHA256).Hash;
        boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o');
        firewall=@(Get-NetFirewallProfile|Sort-Object Name|Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction)}
}
try{
    if($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or -not [Environment]::Is64BitProcess){throw 'native_x64_required'}
    $owner=Get-Content (Join-Path $root 'owner.json') -Raw|ConvertFrom-Json
    if($owner.windowsRoot -ne $root){throw 'owner_binding_invalid'}
    $transport=Get-Content (Join-Path $root 'transport.json') -Raw|ConvertFrom-Json
    foreach($item in $transport.files.PSObject.Properties){
        if($item.Name -match '(^|[\/])\.\.([\/]|$)' -or [IO.Path]::IsPathRooted($item.Name)){throw 'source_path_invalid'}
        $path=Join-Path $root $item.Name
        if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $item.Value){throw 'source_hash_changed'}
    }
    $sourceLock=Get-Content (Join-Path $root 'source-lock.json') -Raw|ConvertFrom-Json
    $build=[int](Get-CimInstance Win32_OperatingSystem).BuildNumber
    if($sourceLock.profile.builds -notcontains $build){throw 'profile_os_unsupported'}
    $receipt.build=$build
    $receipt.toolVersion=$sourceLock.toolVersion
    $receipt.profileId=$sourceLock.profile.id
    $source=Join-Path $root 'source'
    foreach($item in $sourceLock.files.PSObject.Properties){
        if((Get-FileHash -LiteralPath (Join-Path $source $item.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $item.Value){throw 'upstream_hash_changed'}
    }
    $list=Join-Path $source $sourceLock.profile.file
    $rows=@(Import-Csv -LiteralPath $list)
    if($rows.Count -ne $sourceLock.profile.rowCount){throw 'source_row_count_changed'}
    foreach($row in $rows){if($sourceLock.profile.methods -notcontains $row.Method){throw 'unreviewed_source_method'}}
    $before=Get-ReferenceBaseline 'before'
    $before|ConvertTo-Json -Depth 8|Set-Content (Join-Path $root 'before.json') -Encoding UTF8
    $env:TEMP=Join-Path $root 'tmp'
    $env:TMP=$env:TEMP
    [IO.Directory]::CreateDirectory($env:TEMP)|Out-Null
    Set-Location -LiteralPath $root
    $probe=Join-Path $root 'probe\Sikkerheit.HardeningReferenceProbe.exe'
    if(Test-Path -LiteralPath $probe){
        $probeOutput=@(& $probe)
        $receipt.nativeProbeExitCode=$LASTEXITCODE
        if($LASTEXITCODE -notin @(0,2)){throw 'native_comparison_probe_failed'}
        ($probeOutput -join "`n")|Set-Content (Join-Path $root 'native-probe.json') -Encoding UTF8
        $probeResult=Get-Content (Join-Path $root 'native-probe.json') -Raw|ConvertFrom-Json
        if($probeResult.collectorAssemblySha256 -ne $transport.files.'probe/Sikkerheit.Agent.Collectors.dll'){throw 'loaded_collector_hash_mismatch'}
        $receipt.loadedCollectorHashVerified=$true
        $tests=Join-Path $root 'probe\Sikkerheit.Agent.Tests.exe'
        if(Test-Path -LiteralPath $tests){
            & $tests -noColor -noLogo -parallelMode none -maxThreads 1 `
                -class '*.CredentialProtectionEvidenceTests' -class '*.WindowsCredentialProtectionNativeTests' `
                -class '*.SecurityInventoryBudgetTests' -class '*.CollectorInvariantTests' `
                -result-xml (Join-Path $root 'native-tests.xml') *> (Join-Path $root 'native-tests.private.log')
            $receipt.nativeTestsExitCode=$LASTEXITCODE
            [xml]$testResult=Get-Content (Join-Path $root 'native-tests.xml')
            $assembly=$testResult.assemblies.assembly
            $receipt.nativeTests=@{total=[int]$assembly.total;passed=[int]$assembly.passed;failed=[int]$assembly.failed;skipped=[int]$assembly.skipped;errors=[int]$assembly.errors}
            if($LASTEXITCODE -ne 0 -or [int]$assembly.total -lt 33 -or [int]$assembly.failed -or [int]$assembly.skipped -or [int]$assembly.errors){throw 'native_tests_failed'}
        }
    }
    $report=Join-Path $root 'reference.csv'
    if(Test-Path -LiteralPath $report){throw 'existing_report_rejected'}
    Import-Module (Join-Path $source 'HardeningKitty.psm1') -Force
    # Exact reviewed Audit invocation only. No HailMary, GPO, Backup, Filter or Intune mode is exposed.
    Invoke-HardeningKitty -Mode Audit -Source GPO -FileFindingList $list -Report -ReportFile $report `
        -SkipMachineInformation -SkipUserInformation -SkipLanguageWarning *> (Join-Path $root 'upstream.private.log')
    $reportInfo=Get-Item -LiteralPath $report
    if($reportInfo.Length -lt 1 -or $reportInfo.Length -gt 1048576){throw 'reference_report_size'}
    $receipt.reportRows=@(Import-Csv -LiteralPath $report).Count
    $receipt.reportSha256=(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant()
    $receipt.expectedRows=$rows.Count
    $receipt.passed=$true
}catch{
    $receipt.failureCode='reference_audit_failed'
    $receipt.failureType=$_.Exception.GetType().Name
    $receipt.passed=$false
}finally{
    $env:TEMP=$previousTemp
    $env:TMP=$previousTmp
    try{
        if($before){
            $after=Get-ReferenceBaseline 'after'
            $after|ConvertTo-Json -Depth 8|Set-Content (Join-Path $root 'after.json') -Encoding UTF8
            $receipt.machineSettingsChanged=(($before|ConvertTo-Json -Depth 8 -Compress) -ne ($after|ConvertTo-Json -Depth 8 -Compress))
            if($receipt.machineSettingsChanged){$receipt.passed=$false;$receipt.failureCode='baseline_changed'}
        }
    }catch{$receipt.passed=$false;$receipt.failureCode='postflight_failed'}
    $receipt.finishedAt=[DateTime]::UtcNow.ToString('o')
    $receipt|ConvertTo-Json -Depth 8|Set-Content (Join-Path $root 'receipt.json') -Encoding UTF8
}
if(-not $receipt.passed){exit 1}
