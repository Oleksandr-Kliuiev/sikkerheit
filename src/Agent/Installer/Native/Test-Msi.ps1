#Requires -Version 5.1
# Inspect the produced database, not just the authoring source. Never installs it.
param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture,[Parameter(Mandatory)][string]$Version)
$ErrorActionPreference='Stop'
$installer=New-Object -ComObject WindowsInstaller.Installer
$database=$installer.OpenDatabase((Resolve-Path -LiteralPath $Path).Path,0)
function Read-Msi([string]$Sql,[switch]$Optional){
    $view=$database.OpenView($Sql)
    try {[void]$view.Execute();$record=$view.Fetch();if($null -eq $record){if($Optional){return $null};throw 'MSI row missing'};return [string]$record.StringData(1)}finally{[void]$view.Close();[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)}
}
try {
    if((Read-Msi "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'") -cne $Version){throw 'MSI version mismatch'}
    if(([string]$database.SummaryInformation(0).Property(7)).Split(';')[0].ToLowerInvariant() -ne $Architecture){throw 'MSI architecture mismatch'}
    $index=0
    foreach($sql in @(
        "SELECT ``StartType`` FROM ``ServiceInstall`` WHERE ``Name``='Sikkerheit.Agent'",
        "SELECT ``ServiceType`` FROM ``ServiceInstall`` WHERE ``Name``='Sikkerheit.Agent'",
        "SELECT ``Event`` FROM ``ServiceControl`` WHERE ``Name``='Sikkerheit.Agent'",
        "SELECT ``SDDLText`` FROM ``MsiLockPermissionsEx`` WHERE ``LockObject``='DATADIR'",
        "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action``='ConfigureRecovery'",
        "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveAgentData'",
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveExistingProducts'",
        "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action``='RollbackRecovery'",
        "SELECT ``Source`` FROM ``CustomAction`` WHERE ``Action``='RollbackRecovery'",
        "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RollbackRecovery'",
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RollbackRecoveryFlag'")){
        $value=Read-Msi $sql
        $expected=@('2','16','163','O:SYG:SYD:P(A;OICI;FA;;;SY)','3090','REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE','1501','3362','System64Folder','REMOVE="ALL" AND UPGRADINGPRODUCTCODE','1851')[$index++]
        if($value -cne $expected){throw "MSI invariant failed: expected $expected"}
    }
    # Windows Installer SQL does not support aggregate functions such as COUNT.
    $run=Read-Msi 'SELECT `Value` FROM `Registry` WHERE `Registry`=''TrayStartup''' -Optional
    if($null -ne $run){
        if($run -notmatch '^"\[#F\d+\]" --background$'){throw 'Tray startup must quote the installed executable without elevation'}
        if((Read-Msi 'SELECT `Value` FROM `Registry` WHERE `Registry`=''StatusPath''') -cne '#1'){throw 'Public status opt-in mismatch'}
        if((Read-Msi 'SELECT `Target` FROM `Shortcut` WHERE `Shortcut`=''TrayStartMenu''') -notmatch '^\[#F\d+\]$'){throw 'Tray Start menu target mismatch'}
    }
    Write-Output 'PASS native MSI database: identity, service, ACL, deferred SYSTEM actions, transactional upgrade, optional tray'
}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
