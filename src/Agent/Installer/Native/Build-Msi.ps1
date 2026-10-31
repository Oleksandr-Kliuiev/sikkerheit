#Requires -Version 5.1
param([Parameter(Mandatory)][string]$Version,[Parameter(Mandatory)][string]$Manufacturer,
    [Parameter(Mandatory)][string]$ServerUrl,[Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture,
    [Parameter(Mandatory)][string]$PublishDirectory,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
if($env:OS -ne 'Windows_NT'){throw 'Native MSI authoring requires Windows'}
$parts=$Version.Split('.')
if($Version -notmatch '^\d+\.\d+\.\d+$' -or [int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535){throw 'Invalid MSI version'}
$origin=$null
if(-not [Uri]::TryCreate($ServerUrl,[UriKind]::Absolute,[ref]$origin) -or $origin.Scheme -ne 'https' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/' -or $ServerUrl -match '[\[\]"]'){throw 'Invalid HTTPS origin'}
$ServerUrl=$origin.GetLeftPart([UriPartial]::Authority)
$PublishDirectory=(Resolve-Path -LiteralPath $PublishDirectory).Path
$Output=[IO.Path]::GetFullPath($Output)
[void](New-Item -ItemType Directory -Path (Split-Path $Output) -Force)
. (Join-Path $PSScriptRoot 'Database.ps1')
. (Join-Path $PSScriptRoot 'Tables.ps1')
. (Join-Path $PSScriptRoot 'Product.ps1')
. (Join-Path $PSScriptRoot 'Tray.ps1')
$working=Join-Path ([IO.Path]::GetTempPath()) ('Sikkerheit-Msi-'+[Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $working)
$script:Installer=$null;$script:Database=$null
try {
    $script:Installer=New-Object -ComObject WindowsInstaller.Installer
    $temporary=Join-Path $working 'agent.msi'
    $script:Database=$script:Installer.OpenDatabase($temporary,3)
    Initialize-MsiTables
    Add-AgentProduct
    $files=@(Get-ChildItem -LiteralPath $PublishDirectory -File -Recurse | Where-Object {$_.Extension -ne '.pdb'} | Sort-Object FullName)
    if($files.Count -gt 30000 -or $files.Count -eq 0){throw 'Invalid payload file count'}
    $directories=@{''='INSTALLFOLDER'}
    $ddf=New-Object Collections.Generic.List[string]
    foreach($line in @('.OPTION EXPLICIT','.Set Cabinet=ON','.Set Compress=ON','.Set CompressionType=LZX','.Set CompressionMemory=21','.Set MaxDiskSize=0','.Set CabinetNameTemplate=agent.cab',('.Set DiskDirectoryTemplate="'+$working+'"'),('.Set InfFileName="'+(Join-Path $working 'setup.inf')+'"'),('.Set RptFileName="'+(Join-Path $working 'setup.rpt')+'"'))){$ddf.Add($line)}
    $sequence=0
    foreach($file in $files){
        if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked payload files are not allowed'}
        $relative=$file.FullName.Substring($PublishDirectory.Length+1)
        if($relative -match '["\r\n]'){throw 'Unsupported payload filename'}
        $folder=[IO.Path]::GetDirectoryName($relative)
        $parent='';$directory='INSTALLFOLDER'
        if($folder){
            foreach($segment in $folder.Split('\')){
                $current=if($parent){$parent+'\'+$segment}else{$segment}
                if(-not $directories.ContainsKey($current)){
                    $id='D'+(Get-StableMsiGuid $current).Replace('-','').Trim('{}')
                    Add-MsiRow Directory @('Directory','Directory_Parent','DefaultDir') @($id,$directory,('DIR'+$directories.Count+'|'+$segment))
                    $directories[$current]=$id
                }
                $directory=$directories[$current];$parent=$current
            }
        }
        $sequence++
        $id='F'+$sequence
        $component='C'+$sequence
        $guid=Get-StableMsiGuid "$Architecture|$relative"
        if($relative -ceq 'Sikkerheit.Agent.exe'){$id='AgentExe';$component='AgentService';$guid='{3D2A6F7E-1B94-4F3E-8C55-2F0A9D6B7E41}'}
        Add-MsiRow Component @('Component','ComponentId','Directory_','Attributes','KeyPath') @($component,$guid,$directory,256,$id)
        Add-MsiRow FeatureComponents @('Feature_','Component_') @('Main',$component)
        $fileVersion=[string]$script:Installer.FileVersion($file.FullName,0)
        $language=[string]$script:Installer.FileVersion($file.FullName,1)
        Add-MsiRow File @('File','Component_','FileName','FileSize','Version','Language','Attributes','Sequence') @($id,$component,('F'+$sequence+'|'+$file.Name),[int]$file.Length,$fileVersion,$language,512,$sequence)
        if($relative -ceq 'Tray\Sikkerheit.Agent.Tray.exe'){Add-AgentTray -FileId $id -ComponentId $component}
        if(-not $fileVersion){
            $hash=$script:Installer.FileHash($file.FullName,0)
            Add-MsiRow MsiFileHash @('File_','Options','HashPart1','HashPart2','HashPart3','HashPart4') @($id,0,[int]$hash.IntegerData(1),[int]$hash.IntegerData(2),[int]$hash.IntegerData(3),[int]$hash.IntegerData(4))
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($hash)
        }
        $ddf.Add(('"'+$file.FullName+'" '+$id))
    }
    $ddfPath=Join-Path $working 'agent.ddf'
    [IO.File]::WriteAllLines($ddfPath,$ddf,[Text.Encoding]::Default)
    $log=& "$env:SystemRoot\System32\makecab.exe" /f $ddfPath 2>&1
    if($LASTEXITCODE -ne 0){throw ('makecab failed: '+($log|Select-Object -Last 5|Out-String))}
    Add-MsiRow Media @('DiskId','LastSequence','Cabinet') @(1,$sequence,'#agent.cab')
    $view=$script:Database.OpenView('INSERT INTO `_Streams` (`Name`,`Data`) VALUES (?,?)')
    $record=$script:Installer.CreateRecord(2)
    try {$record.StringData(1)='agent.cab';$record.SetStream(2,(Join-Path $working 'agent.cab'));[void]$view.Execute($record)}finally{[void]$view.Close();[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}
    $summary=$script:Database.SummaryInformation(20)
    $summary.Property(2)='Installation Database';$summary.Property(3)='Sikkerheit Agent';$summary.Property(4)=$Manufacturer
    $summary.Property(7)=$(if($Architecture -eq 'arm64'){'Arm64;1033'}else{'x64;1033'})
    $summary.Property(9)='{'+[Guid]::NewGuid().ToString().ToUpperInvariant()+'}'
    $summary.Property(14)=500;$summary.Property(15)=2;$summary.Property(18)='Sikkerheit Native MSI v1';$summary.Property(19)=2
    $summary.Persist();[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
    $script:Database.Commit()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($script:Database);$script:Database=$null
    Copy-Item -LiteralPath $temporary -Destination $Output -Force
    $provenance=[ordered]@{schemaVersion=1;builder='sikkerheit-native-msi-v1';version=$Version;architecture=$Architecture;serverUrl=$ServerUrl;msiSha256=(Get-FileHash $Output).Hash.ToLowerInvariant();files=@($files|ForEach-Object{[ordered]@{path=$_.FullName.Substring($PublishDirectory.Length+1);sha256=(Get-FileHash $_.FullName).Hash.ToLowerInvariant()}})}
    $provenance|ConvertTo-Json -Depth 5|Set-Content ($Output+'.build.json') -Encoding UTF8
    Write-Output "Native MSI built: $Output ($sequence files)"
} finally {
    if($script:Database){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($script:Database)}
    if($script:Installer){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($script:Installer)}
    [GC]::Collect();[GC]::WaitForPendingFinalizers();[GC]::Collect()
    Remove-Item -LiteralPath $working -Recurse -Force
}
