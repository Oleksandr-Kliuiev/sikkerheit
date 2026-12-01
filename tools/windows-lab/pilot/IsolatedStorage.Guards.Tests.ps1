# Portable pure/AST checks only: no Windows, VHD, service, disk, ACL, registry or process API is invoked.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'IsolatedStorage.Preparation.ps1')
$run='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';$vm='11111111-2222-4333-8444-555555555555'
$plan=[pscustomobject]@{schemaVersion='sikkerheit-isolated-storage-plan-v1';approved=$true;persistentVmApproved=$true;
    runId=$run;vmUuid=$vm;targetHostname='OWNED-X64-VM';driveLetter='T';vhdMaximumBytes=268435456;
    agentSha256='4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17';sourceTreeSha256='1a044ad29325075efacfabb138a3d3a892baa7c5a74e6631ad4389bbaa42ba0c';
    executableSha256='d1c251f0a3d8c969c23d9e81e6b07e23a53b76ec152a6dfd2d35d97f41bd098a';msiSha256='e0eee1b36156c0f975716311762437d20d77563190be076c3fe94723d9a76235'}
$root='C:\ProgramData\SikkerheitLabAccess\isolated-storage-'+([Guid]$run).ToString('N')
$marker=[pscustomobject]@{schemaVersion='sikkerheit-isolated-storage-owner-v1';runId=$run;vmUuid=$vm;root=$root;
    vhdPath=$root+'\storage.vhdx';dataDirectory='T:\SikkerheitAgent'}
$facts=[pscustomobject]@{os='Windows_NT';arch='AMD64';process64=$true;sid='S-1-5-18';manufacturer='Microsoft Corporation';model='Virtual Machine';
    hypervisor=$true;domainJoined=$false;hostname='OWNED-X64-VM';vmUuid=$vm;serviceState='Stopped';serviceAccount='LocalSystem';
    serviceDataDirectory='T:\SikkerheitAgent';dataOverrideCount=1;agentSha256='4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17';executableSha256='d1c251f0a3d8c969c23d9e81e6b07e23a53b76ec152a6dfd2d35d97f41bd098a'}
$count=0
if((Assert-IsolatedStorageFacts $plan $facts $marker).vhdPath -cne $marker.vhdPath){throw 'Positive pure facts failed'};$count++
foreach($change in @(
    @('plan','approved',$false),@('plan','approved','true'),@('plan','persistentVmApproved',$false),@('plan','persistentVmApproved','true'),
    @('plan','driveLetter','C'),@('plan','vhdMaximumBytes',1073741824),@('plan','msiSha256',('b'*64)),@('plan','executableSha256',('b'*64)),
    @('plan','agentSha256',('b'*64)),@('plan','sourceTreeSha256',('b'*64)),
    @('facts','manufacturer','Dell Inc.'),@('facts','model','OptiPlex 7040'),@('facts','hostname','PHYSICAL-OTHER'),
    @('facts','vmUuid','22222222-3333-4444-8555-666666666666'),@('facts','sid','S-1-5-21-untrusted'),
    @('facts','arch','ARM64'),@('facts','domainJoined',$true),@('facts','hypervisor',$false),@('facts','serviceState','Running'),
    @('facts','serviceDataDirectory','C:\ProgramData\Sikkerheit\Agent'),@('facts','dataOverrideCount',2),@('facts','agentSha256',('c'*64)),@('facts','executableSha256',('c'*64)),
    @('marker','root','C:\ProgramData\Sikkerheit\Agent'),@('marker','vhdPath','C:\foreign.vhdx'),@('marker','dataDirectory','C:\foreign')
)){
    $p=$plan|ConvertTo-Json|ConvertFrom-Json;$f=$facts|ConvertTo-Json|ConvertFrom-Json;$m=$marker|ConvertTo-Json|ConvertFrom-Json
    $target=switch($change[0]){'plan'{$p}'facts'{$f}'marker'{$m}};$target.($change[1])=$change[2]
    $refused=$false;try{[void](Assert-IsolatedStorageFacts $p $f $m)}catch{$refused=$true}
    if(-not $refused){throw ('Guard failed: '+$change[0]+'.'+$change[1])};$count++
}
$nativeCalls=0
function Get-CimInstance { $script:nativeCalls++;throw 'Native discovery must never run in portable tests' }
$default=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'IsolatedStorage.Plan.example.json') -Raw|ConvertFrom-Json
if($default.approved -isnot [bool] -or $default.approved -ne $false -or $default.persistentVmApproved -isnot [bool] -or
   $default.persistentVmApproved -ne $false -or $null -ne $default.vmUuid -or $null -ne $default.runId){throw 'Example may not assume approval or VM identity'}
$operations=@('New-IsolatedStorageVolume','New-IsolatedStorageFill','Remove-IsolatedStorageFill','Set-IsolatedStorageWriteDenial','Restore-IsolatedStorageAcl','Dismount-IsolatedStorageVolume')
foreach($operation in $operations){$refused=$false;try{& $operation $default}catch{$refused=$true}
    if(-not $refused -or $nativeCalls -ne 0){throw 'Unapproved primitive reached native discovery'};$count++}
foreach($file in @('IsolatedStorage.Guards.ps1','IsolatedStorage.Preparation.ps1')){
    $tokens=$null;$issues=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file),[ref]$tokens,[ref]$issues)
    if($issues.Count){throw 'Source syntax failed'}
    $forbidden=@('Stop-Service','Start-Service','Restart-Service','Stop-Process','Restart-Computer','Clear-Disk','Set-ItemProperty','Enable-WindowsOptionalFeature')
    foreach($command in $ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){
        if($command.GetCommandName() -in $forbidden){throw 'Out-of-scope hardware/service action present'}
    }
    foreach($function in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
        if($function.Name -in $operations){
            $commands=@($function.Body.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))
            if($commands[0].GetCommandName() -notin @('Get-IsolatedStorageContext','Get-IsolatedStorageVolume','Get-IsolatedStorageVhd')){throw 'Primitive lacks leading identity gate'}
        }
    }
}
[ordered]@{portable=$true;guardCasesPassed=$count;nativeCalls=$nativeCalls;nativeWindowsQualified=$false;
    actualInstalledWriterFaultObserved=$false;crashDuringWriteSupported=$false;faultMatrixQualified=$false}|ConvertTo-Json -Compress
