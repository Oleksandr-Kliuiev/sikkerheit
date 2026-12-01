# Windows Installer COM authoring helpers; no downloaded compiler or SDK redistributables.
function New-MsiTable([string]$Name, [string]$Columns, [string]$Key) {
    try {$view=$script:Database.OpenView(('CREATE TABLE `{0}` ({1} PRIMARY KEY `{2}`) HOLD' -f $Name,$Columns,$Key))}
    catch {throw ('Cannot create MSI table '+$Name+': '+$script:Installer.LastErrorRecord().FormatText())}
    try {[void]$view.Execute()} finally {[void]$view.Close();[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)}
}
function Add-MsiRow([string]$Table, [string[]]$Columns, [object[]]$Values) {
    $names=($Columns|ForEach-Object {'`'+$_+'`'}) -join ','
    $parameters=($Values|ForEach-Object {'?'}) -join ','
    try {$view=$script:Database.OpenView("INSERT INTO ``$Table`` ($names) VALUES ($parameters)")}
    catch {throw ('Cannot insert MSI table '+$Table+': '+$script:Installer.LastErrorRecord().FormatText())}
    $record=$script:Installer.CreateRecord($Values.Count)
    try {
        for($i=0;$i -lt $Values.Count;$i++) {
            if($null -eq $Values[$i]){continue}
            if($Values[$i] -is [int]){$record.IntegerData($i+1)=$Values[$i]}
            else{$record.StringData($i+1)=[string]$Values[$i]}
        }
        [void]$view.Execute($record)
    } finally {[void]$view.Close();[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)}
}
function Get-StableMsiGuid([string]$Text) {
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$bytes=$hash.ComputeHash([Text.Encoding]::UTF8.GetBytes('Sikkerheit.NativeMsi.v1|'+$Text))} finally {$hash.Dispose()}
    $guidBytes=New-Object byte[] 16
    [Array]::Copy($bytes,$guidBytes,16)
    return '{'+(New-Object Guid (,$guidBytes)).ToString().ToUpperInvariant()+'}'
}
function Add-MsiProperty([string]$Name,[string]$Value) {Add-MsiRow Property @('Property','Value') @($Name,$Value)}
function Add-MsiSequence([string]$Action,[int]$Sequence,[string]$Condition) {
    Add-MsiRow InstallExecuteSequence @('Action','Condition','Sequence') @($Action,$Condition,$Sequence)
}
