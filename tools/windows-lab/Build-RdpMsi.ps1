#Requires -Version 5.1
param([Parameter(Mandatory)][string]$LabRoot)
$ErrorActionPreference='Stop'
$p=Get-Content ($LabRoot+'\profile.json') -Raw|ConvertFrom-Json
if($LabRoot -cne ('C:\ProgramData\SikkerheitLabAccess\vps-v2-'+$p.identifier) -or
    (Get-Content ($LabRoot+'\owner.txt') -Raw).Trim() -cne $p.identifier -or
    $p.scenario -cne 'rdp-user-session' -or $p.origin -cne 'https://127.0.0.1:29845/' -or
    (Get-Service Sikkerheit.Agent -ErrorAction SilentlyContinue) -or (Test-Path ($LabRoot+'\Sikkerheit.Agent.msi'))){throw 'Fresh owned loopback RDP lab required'}
$msi=$LabRoot+'\Sikkerheit.Agent.msi'
$null=& ($LabRoot+'\Native\Build-Msi.ps1') -Version '0.3.3' -Manufacturer 'Sikkerheit Lab' -ServerUrl $p.origin -Architecture x64 -PublishDirectory ($LabRoot+'\payload') -Output $msi
$null=& ($LabRoot+'\Native\Test-Msi.ps1') -Path $msi -Architecture x64 -Version '0.3.3'
$installer=New-Object -ComObject WindowsInstaller.Installer;$db=$installer.OpenDatabase($msi,0)
try{
 $v=$db.OpenView('SELECT `Value` FROM `Property` WHERE `Property`=''ProductCode''');$v.Execute();$product=[string]$v.Fetch().StringData(1);$v.Close()
 @{msiSha256=(Get-FileHash $msi).Hash.ToLowerInvariant();productCode=$product;nativeDatabaseChecksPassed=$true;installed=$false}|ConvertTo-Json|Set-Content ($LabRoot+'\build-result.json') -Encoding UTF8
}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db);[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)}
