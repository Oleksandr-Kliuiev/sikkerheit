#Requires -Version 5.1
# Definitions only. Dedicated persistent VM preparation; never run against physical installed-agent data.
Set-StrictMode -Version 2.0

function Assert-IsolatedStorageFacts($Plan,$Facts,$Marker) {
    if($Plan.schemaVersion -cne 'sikkerheit-isolated-storage-plan-v1' -or
       $Plan.approved -isnot [bool] -or $Plan.approved -cne $true -or
       $Plan.persistentVmApproved -isnot [bool] -or $Plan.persistentVmApproved -cne $true){throw 'Explicit dedicated VM approval required'}
    $id=[Guid]::Empty;$vm=[Guid]::Empty
    if(-not [Guid]::TryParse([string]$Plan.runId,[ref]$id) -or $id -eq [Guid]::Empty -or
       -not [Guid]::TryParse([string]$Plan.vmUuid,[ref]$vm) -or $vm -eq [Guid]::Empty -or
       $Plan.targetHostname -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,62}$' -or
       $Plan.driveLetter -cnotmatch '^[R-Z]$' -or $Plan.vhdMaximumBytes -ne 268435456){throw 'Bounded dedicated VM plan required'}
    $virtual=($Facts.manufacturer -ceq 'Microsoft Corporation' -and $Facts.model -ceq 'Virtual Machine') -or
        ($Facts.manufacturer -ceq 'VMware, Inc.' -and $Facts.model -ceq 'VMware Virtual Platform')
    if($Facts.os -cne 'Windows_NT' -or $Facts.arch -cne 'AMD64' -or $Facts.process64 -ne $true -or
       $Facts.sid -cne 'S-1-5-18' -or -not $virtual -or $Facts.hypervisor -ne $true -or $Facts.domainJoined -ne $false -or
       $Facts.hostname -ine $Plan.targetHostname -or ([Guid]$Facts.vmUuid) -ne $vm){throw 'Selected native dedicated VM required; physical hosts refused'}
    $root='C:\ProgramData\SikkerheitLabAccess\isolated-storage-'+$id.ToString('N')
    $data=$Plan.driveLetter+':\SikkerheitAgent'
    if($Marker.schemaVersion -cne 'sikkerheit-isolated-storage-owner-v1' -or
       ([Guid]$Marker.runId) -ne $id -or ([Guid]$Marker.vmUuid) -ne $vm -or $Marker.root -cne $root -or
       $Marker.vhdPath -cne ($root+'\storage.vhdx') -or $Marker.dataDirectory -cne $data){throw 'Exact VM/run owner marker required'}
    if($Facts.serviceState -cne 'Stopped' -or $Facts.serviceAccount -cne 'LocalSystem' -or
       $Facts.serviceDataDirectory -cne $data -or $Facts.dataOverrideCount -ne 1 -or
       $Facts.agentSha256 -cne '4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17' -or
       $Facts.executableSha256 -cne $Plan.executableSha256 -or
       $Plan.executableSha256 -cne 'd1c251f0a3d8c969c23d9e81e6b07e23a53b76ec152a6dfd2d35d97f41bd098a' -or
       $Plan.agentSha256 -cne '4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17' -or
       $Plan.sourceTreeSha256 -cne '1a044ad29325075efacfabb138a3d3a892baa7c5a74e6631ad4389bbaa42ba0c' -or
       $Plan.msiSha256 -cne 'e0eee1b36156c0f975716311762437d20d77563190be076c3fe94723d9a76235'){
        throw 'Exact stopped .13 service must already be bound to the owned VHD data directory'
    }
    [pscustomobject]@{root=$root;vhdPath=$Marker.vhdPath;dataDirectory=$data;driveLetter=$Plan.driveLetter;runId=$id.ToString('D');vmUuid=$vm.ToString('D')}
}

function Assert-IsolatedStoragePrivatePath([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while($item){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected storage path refused'}
        if($item -is [IO.DirectoryInfo]){$item=$item.Parent}else{$item=$item.Directory}}
    $acl=Get-Acl -LiteralPath $Path
    $trusted=@('S-1-5-18','S-1-5-32-544')
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Private owner required'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){throw 'System/Admin-only storage root required'}
    }
}

function Get-IsolatedStorageContext($Plan) {
    # Approval is checked before Windows discovery. Caller must provision the marker/config/rollback separately.
    if($Plan.approved -isnot [bool] -or $Plan.approved -cne $true -or
       $Plan.persistentVmApproved -isnot [bool] -or $Plan.persistentVmApproved -cne $true){throw 'No native preparation without VM approval'}
    if($env:OS -cne 'Windows_NT'){throw 'Windows VM required'}
    $root='C:\ProgramData\SikkerheitLabAccess\isolated-storage-'+([Guid]$Plan.runId).ToString('N')
    Assert-IsolatedStoragePrivatePath $root
    $markerPath=Join-Path $root 'isolated-storage-owner.json'
    Assert-IsolatedStoragePrivatePath $markerPath
    if((Get-Item $markerPath).Length -gt 16384){throw 'Bounded owner marker required'}
    $marker=Get-Content -LiteralPath $markerPath -Raw|ConvertFrom-Json
    $system=Get-CimInstance Win32_ComputerSystem;$product=Get-CimInstance Win32_ComputerSystemProduct
    $service=@(Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'")
    if($service.Count -ne 1){throw 'One owned VM service required'}
    $install=Join-Path $env:ProgramFiles 'Sikkerheit\Agent';$exe=Join-Path $install 'Sikkerheit.Agent.exe'
    if(([string]$service[0].PathName) -cnotmatch ('^"'+[regex]::Escape($exe)+'"\s+"--Agent:ServerUrl=https://[^"\s]+"\s+"--Agent:Proxy=[^"]*"$')){throw 'Unexpected service command refused'}
    $properties=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent'
    $entries=@();if($properties.PSObject.Properties['Environment']){$entries=@($properties.Environment|Where-Object{$_ -match '(?i)^(SIKKERHEIT_)?Agent(__|:)DataDirectory='})}
    if($entries.Count -ne 1 -or $entries[0] -cne ('SIKKERHEIT_Agent__DataDirectory='+$marker.dataDirectory)){throw 'Explicit owned service data binding required'}
    foreach($scope in @('Machine','User','Process')){
        foreach($name in [Environment]::GetEnvironmentVariables($scope).Keys){
            if([string]$name -match '(?i)^(SIKKERHEIT_)?Agent(__|:)DataDirectory$'){throw 'Ambiguous ambient data override refused'}
        }
    }
    # SIKKERHEIT_ provider has final precedence; no service command/config/environment is changed by this tool.
    $facts=[pscustomobject]@{os=$env:OS;arch=$env:PROCESSOR_ARCHITECTURE;process64=[Environment]::Is64BitProcess;
        sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;manufacturer=$system.Manufacturer;model=$system.Model;
        hypervisor=[bool]$system.HypervisorPresent;domainJoined=[bool]$system.PartOfDomain;hostname=$env:COMPUTERNAME;vmUuid=$product.UUID;
        serviceState=$service[0].State;serviceAccount=$service[0].StartName;serviceDataDirectory=$entries[0].Substring($entries[0].IndexOf('=')+1);dataOverrideCount=$entries.Count;
        agentSha256=(Get-FileHash (Join-Path $install 'Sikkerheit.Agent.dll')).Hash.ToLowerInvariant();executableSha256=(Get-FileHash $exe).Hash.ToLowerInvariant()}
    Assert-IsolatedStorageFacts $Plan $facts $marker
}

function Get-IsolatedStorageVhd($Plan) {
    $context=Get-IsolatedStorageContext $Plan
    $receiptPath=Join-Path $context.root 'storage-vhd.json';Assert-IsolatedStoragePrivatePath $receiptPath
    if((Get-Item $receiptPath).Length -gt 16384){throw 'Bounded VHD receipt required'}
    $receipt=Get-Content -LiteralPath $receiptPath -Raw|ConvertFrom-Json
    Assert-IsolatedStoragePrivatePath $context.vhdPath
    $vhd=Get-VHD -Path $context.vhdPath
    if($receipt.schemaVersion -cne 'sikkerheit-isolated-storage-vhd-v1' -or $receipt.prepared -isnot [bool] -or
       $receipt.runId -cne $context.runId -or $receipt.vmUuid -cne $context.vmUuid -or $receipt.path -cne $context.vhdPath -or
       $vhd.Path -ine $context.vhdPath -or ([string]$vhd.DiskIdentifier) -cne $receipt.diskIdentifier -or
       $vhd.Size -ne 268435456){throw 'Owned VHD identity required'}
    [pscustomobject]@{context=$context;receipt=$receipt;vhd=$vhd}
}

function Get-IsolatedStorageVolume($Plan) {
    $owned=Get-IsolatedStorageVhd $Plan;$context=$owned.context;$receipt=$owned.receipt;$vhd=$owned.vhd
    if($receipt.prepared -cne $true -or -not $vhd.Attached){throw 'Prepared attached VHD required'}
    $disk=Get-Disk -Number $vhd.DiskNumber
    $partition=Get-Partition -DriveLetter $context.driveLetter
    $volume=Get-Volume -DriveLetter $context.driveLetter
    if($disk.UniqueId -cne $receipt.diskUniqueId -or $disk.Size -ne 268435456 -or $disk.IsBoot -or $disk.IsSystem -or
       $partition.DiskNumber -ne $disk.Number -or
       $volume.FileSystem -cne 'NTFS' -or $volume.FileSystemLabel -cne $receipt.label){throw 'Owned NTFS volume required'}
    [pscustomobject]@{context=$context;receipt=$receipt;volume=$volume}
}
