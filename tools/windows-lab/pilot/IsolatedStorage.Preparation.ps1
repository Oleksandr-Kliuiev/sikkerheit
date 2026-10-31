#Requires -Version 5.1
# Definitions only. Requires already-provisioned Hyper-V VHD management cmdlets; never enables a feature.
. (Join-Path $PSScriptRoot 'IsolatedStorage.Guards.ps1')

function New-IsolatedStorageVolume($Plan) {
    $context=Get-IsolatedStorageContext $Plan
    foreach($name in @('New-VHD','Get-VHD','Mount-VHD','Dismount-VHD','Get-Disk','Initialize-Disk','New-Partition','Format-Volume')){
        if(-not (Get-Command $name -ErrorAction SilentlyContinue)){throw 'VHD management capability unavailable; no automatic feature installation'}
    }
    if((Test-Path -LiteralPath $context.vhdPath) -or (Test-Path -LiteralPath (Join-Path $context.root 'storage-vhd.json')) -or
       (Get-Volume -DriveLetter $context.driveLetter -ErrorAction SilentlyContinue)){throw 'Fresh owned VHD and unused drive letter required'}
    if(([IO.DriveInfo]::new('C:\')).AvailableFreeSpace -lt 1073741824){throw 'Host volume free-space reserve required'}
    $created=New-VHD -Path $context.vhdPath -Dynamic -SizeBytes 268435456 -ErrorAction Stop
    $label='SIKK-'+([Guid]$context.runId).ToString('N').Substring(0,12)
    $receipt=[ordered]@{schemaVersion='sikkerheit-isolated-storage-vhd-v1';runId=$context.runId;vmUuid=$context.vmUuid;
        path=$context.vhdPath;diskIdentifier=[string]$created.DiskIdentifier;diskUniqueId=$null;label=$label;prepared=$false;
        installedWriterFaultObserved=$false;crashDuringWriteSupported=$false;qualification=$false}
    $receiptPath=Join-Path $context.root 'storage-vhd.json'
    $receipt|ConvertTo-Json|Set-Content -LiteralPath $receiptPath -Encoding UTF8 -ErrorAction Stop
    $mounted=Mount-VHD -Path $context.vhdPath -NoDriveLetter -Passthru -ErrorAction Stop
    $check=Get-VHD -Path $context.vhdPath
    if(([string]$check.DiskIdentifier) -cne $receipt.diskIdentifier -or $check.Size -ne 268435456 -or
       -not $check.Attached -or $null -eq $mounted.DiskNumber -or $check.DiskNumber -ne $mounted.DiskNumber){throw 'VHD identity changed'}
    $disk=Get-Disk -Number $mounted.DiskNumber
    if($disk.PartitionStyle -cne 'RAW' -or $disk.IsBoot -or $disk.IsSystem -or $disk.Size -ne 268435456){throw 'Only newly created bounded RAW VHD may be formatted'}
    $receipt.diskUniqueId=[string]$disk.UniqueId
    [void](Initialize-Disk -Number $disk.Number -PartitionStyle GPT -PassThru -ErrorAction Stop)
    $receipt.diskUniqueId=[string](Get-Disk -Number $disk.Number).UniqueId
    $receipt.diskIdentifier=[string](Get-VHD -Path $context.vhdPath).DiskIdentifier
    $receipt|ConvertTo-Json|Set-Content -LiteralPath $receiptPath -Encoding UTF8 -ErrorAction Stop
    $partition=New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $context.driveLetter -ErrorAction Stop
    [void]($partition|Format-Volume -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false -ErrorAction Stop)
    # GPT initialization may change disk.UniqueId; retain the post-initialization value for every later guard.
    $receipt.diskUniqueId=[string](Get-Disk -Number $disk.Number).UniqueId
    $receipt.diskIdentifier=[string](Get-VHD -Path $context.vhdPath).DiskIdentifier;$receipt.prepared=$true
    $receipt|ConvertTo-Json|Set-Content -LiteralPath $receiptPath -Encoding UTF8 -ErrorAction Stop
    [void](Get-IsolatedStorageVolume $Plan)
    $receipt
}

function New-IsolatedStorageFill($Plan) {
    $owned=Get-IsolatedStorageVolume $Plan
    $path=$owned.context.driveLetter+':\sikkerheit-fill-'+([Guid]$owned.context.runId).ToString('N')+'.bin'
    if(Test-Path -LiteralPath $path){throw 'Fresh owned filler required'}
    $buffer=New-Object byte[] 65536;$written=0L;$full=$false;$timedOut=$false
    $clock=[Diagnostics.Stopwatch]::StartNew();$cancel=[Threading.CancellationTokenSource]::new();$cancel.CancelAfter(120000)
    $options=[IO.FileOptions]::Asynchronous -bor [IO.FileOptions]::WriteThrough
    $stream=[IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,65536,$options)
    try{
        while($written -lt 268435456 -and $clock.Elapsed.TotalSeconds -lt 120){try{
                $stream.WriteAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()
                $stream.FlushAsync($cancel.Token).GetAwaiter().GetResult();$written+=$buffer.Length}
            catch [IO.IOException]{if(($_.Exception.HResult -band 65535) -ne 112){throw};$full=$true;break}}
        if(-not $full -and $clock.Elapsed.TotalSeconds -ge 120){$timedOut=$true}
    }catch [OperationCanceledException]{$timedOut=$true}finally{$stream.Dispose();$cancel.Dispose()}
    [ordered]@{runId=$owned.context.runId;fillerBytes=$written;volumePreparationObservedDiskFull=$full;
        preparationTimedOut=$timedOut;elapsedSeconds=$clock.Elapsed.TotalSeconds;maximumFillSeconds=120;
        installedWriterFaultObserved=$false;qualification=$false;remainingGap='Actual installed service SQLITE_FULL/integrity/queue/sequence evidence is still required'}
}

function Remove-IsolatedStorageFill($Plan) {
    $owned=Get-IsolatedStorageVolume $Plan
    $path=$owned.context.driveLetter+':\sikkerheit-fill-'+([Guid]$owned.context.runId).ToString('N')+'.bin'
    if(Test-Path -LiteralPath $path){$file=Get-Item -LiteralPath $path
        if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 268435456){throw 'Owned bounded regular filler required'}
        Remove-Item -LiteralPath $path -ErrorAction Stop}
}

function Set-IsolatedStorageWriteDenial($Plan) {
    $owned=Get-IsolatedStorageVolume $Plan;$file=Join-Path $owned.context.dataDirectory 'agent.db'
    Assert-IsolatedStoragePrivatePath $file
    $backup=Join-Path $owned.context.root 'storage-acl.json'
    if(Test-Path -LiteralPath $backup){throw 'Fresh ACL backup required'}
    $acl=Get-Acl -LiteralPath $file
    [ordered]@{runId=$owned.context.runId;vmUuid=$owned.context.vmUuid;diskIdentifier=$owned.receipt.diskIdentifier;
        path=$file;sddl=$acl.Sddl;installedWriterFaultObserved=$false;qualification=$false}|ConvertTo-Json|Set-Content -LiteralPath $backup -Encoding UTF8 -ErrorAction Stop
    $sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $rights=[Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,[Security.AccessControl.AccessControlType]::Deny))
    Set-Acl -LiteralPath $file -AclObject $acl -ErrorAction Stop
    [ordered]@{prepared=$true;installedWriterFaultObserved=$false;qualification=$false;
        remainingGap='Service is stopped; real writer must subsequently demonstrate SQLITE_READONLY8. ACL denial may instead produce CANTOPEN or no fault on an existing handle'}
}

function Restore-IsolatedStorageAcl($Plan) {
    $owned=Get-IsolatedStorageVolume $Plan;$backup=Join-Path $owned.context.root 'storage-acl.json'
    Assert-IsolatedStoragePrivatePath $backup
    if((Get-Item $backup).Length -gt 65536){throw 'Bounded ACL backup required'}
    $saved=Get-Content -LiteralPath $backup -Raw|ConvertFrom-Json;$file=Join-Path $owned.context.dataDirectory 'agent.db'
    if($saved.runId -cne $owned.context.runId -or $saved.vmUuid -cne $owned.context.vmUuid -or
       $saved.diskIdentifier -cne $owned.receipt.diskIdentifier -or $saved.path -cne $file){throw 'Owned ACL rollback binding required'}
    Assert-IsolatedStoragePrivatePath $file
    $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm($saved.sddl)
    Set-Acl -LiteralPath $file -AclObject $acl -ErrorAction Stop
}

function Dismount-IsolatedStorageVolume($Plan) {
    # Can also release a partial/unformatted owned VHD; never discover a disk by drive letter alone.
    $owned=Get-IsolatedStorageVhd $Plan
    if($owned.vhd.Attached){Dismount-VHD -Path $owned.context.vhdPath -ErrorAction Stop}
    if((Get-VHD -Path $owned.context.vhdPath).Attached){throw 'Owned VHD dismount unconfirmed'}
    # Preserve the owned VHD/receipts for review. Never delete data, stop services or kill processes.
}
