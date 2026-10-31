#Requires -Version 7
# Evaluate optional authoring with a record sink; Windows COM is checked by Native/Test-Msi.ps1.
$ErrorActionPreference='Stop'
$script:Rows=@{}
function Add-MsiRow($Table,$Columns,$Values) {
    $row=@{}
    for($i=0;$i -lt $Columns.Count;$i++){$row[$Columns[$i]]=$Values[$i]}
    $script:Rows[$Table+':'+$Values[0]]=$row
}
function Add-MsiSequence($Action,$Sequence,$Condition){$script:Rows['Sequence:'+$Action]=@{Sequence=$Sequence;Condition=$Condition}}
. (Join-Path $PSScriptRoot '../../../src/Agent/Installer/Native/Tray.ps1')
Add-AgentTray -FileId F42 -ComponentId C42
$run=$script:Rows['Registry:TrayStartup']
if($run.Value -cne '"[#F42]" --background' -or $run.Root -ne 2 -or $run.Component_ -cne 'C42'){throw 'Unsafe tray launch registration'}
if($script:Rows['Shortcut:TrayStartMenu'].Target -cne '[#F42]'){throw 'Start menu target mismatch'}
if($script:Rows['Registry:StatusPath'].Value -cne '#1'){throw 'Explicit public status opt-in missing'}
if($script:Rows.Keys.Where({$_ -like 'MsiLockPermissionsEx*' -or $_ -like 'CreateFolder*'}).Count){throw 'MSI must not apply a readable ACL to a preexisting status path'}
if($script:Rows.Keys.Where({$_ -like 'Service*' -or $_ -like 'CustomAction*'}).Count){throw 'Tray must not control the service or launch an elevated process'}
if($script:Rows['Sequence:CreateShortcuts'].Sequence -le 4000){throw 'Shortcut creation must follow file installation'}
Write-Output 'PASS optional tray: quoted startup, installed shortcut, read-only public status, no service actions'
