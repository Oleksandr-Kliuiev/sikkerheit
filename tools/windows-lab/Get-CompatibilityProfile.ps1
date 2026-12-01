#Requires -Version 5.1
# Read-only SSH preflight. Class availability is not collector qualification or lifecycle/ESU proof.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
# The SSH stdout pipe must preserve localized Windows names on Windows PowerShell 5.1.
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$cv=$reg.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
$envkey=$reg.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
$os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$providers=@(
 @('antivirus','root\SecurityCenter2','AntiVirusProduct'),
 @('defenderStatus','root\Microsoft\Windows\Defender','MSFT_MpComputerStatus'),
 @('defenderPreferences','root\Microsoft\Windows\Defender','MSFT_MpPreference'),
 @('bitlocker','root\CIMV2\Security\MicrosoftVolumeEncryption','Win32_EncryptableVolume'),
 @('tpm','root\CIMV2\Security\MicrosoftTpm','Win32_Tpm'),
 @('rdp','root\CIMV2\TerminalServices','Win32_TerminalServiceSetting'),
 @('smbServer','root\Microsoft\Windows\SMB','MSFT_SmbServerConfiguration'),
 @('deviceGuard','root\Microsoft\Windows\DeviceGuard','Win32_DeviceGuard'))
$capabilities=[ordered]@{}
foreach($p in $providers){
 try {
  $null=Get-CimClass -Namespace $p[1] -ClassName $p[2] -OperationTimeoutSec 5 -ErrorAction Stop
  $capabilities[$p[0]]=[ordered]@{status='class_available'}
 } catch {
  $capabilities[$p[0]]=[ordered]@{status='query_failed';exception=$_.Exception.GetType().Name;nativeCode=[string]$_.Exception.NativeErrorCode;errorId=$_.FullyQualifiedErrorId}
 }
}
$dotnet=Get-Command dotnet.exe -CommandType Application -ErrorAction SilentlyContinue|Select-Object -First 1
$runtimes=@();$dotnetCode=$null
if($dotnet){$runtimes=@(& $dotnet.Source --list-runtimes);$dotnetCode=$LASTEXITCODE}
$agent=@(Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'" -OperationTimeoutSec 10|Select-Object Name,State,StartMode,StartName,PathName)
$volume=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -OperationTimeoutSec 10
$result=[ordered]@{
 capturedAt=[DateTime]::UtcNow.ToString('o')
 os=[ordered]@{caption=$os.Caption;version=$os.Version;build=[int]$os.BuildNumber;ubr=$cv.GetValue('UBR');editionId=$cv.GetValue('EditionID');displayVersion=$cv.GetValue('DisplayVersion');releaseId=$cv.GetValue('ReleaseId');productType=[int]$os.ProductType;nativeArchitecture=$envkey.GetValue('PROCESSOR_ARCHITECTURE');processArchitecture=$env:PROCESSOR_ARCHITECTURE;process64Bit=[Environment]::Is64BitProcess;lastBootAt=$os.LastBootUpTime.ToUniversalTime().ToString('o')}
 context=[ordered]@{localSystem=($identity.User.Value -eq 'S-1-5-18');administrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);powershell=$PSVersionTable.PSVersion.ToString()}
 runtime=[ordered]@{dotnetFound=[bool]$dotnet;exitCode=$dotnetCode;installed=$runtimes}
 agent=$agent
 agentPaths=[ordered]@{payloadPresent=(Test-Path -LiteralPath ($env:ProgramFiles+'\Sikkerheit\Agent'));dataPresent=(Test-Path -LiteralPath ($env:ProgramData+'\Sikkerheit\Agent'))}
 providers=$capabilities
 systemVolume=[ordered]@{freeBytes=[long]$volume.FreeSpace;sizeBytes=[long]$volume.Size}
 esuStatus='not_established'
}
$result|ConvertTo-Json -Depth 8 -Compress
$cv.Dispose();$envkey.Dispose();$reg.Dispose()
