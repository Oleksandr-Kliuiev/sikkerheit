#Requires -Version 5.1
<# Read-only Atera preflight. Never installs an agent or reads an enrollment key. #>
param([switch]$Offline,[string]$MsiPath,[string]$ApprovedSha256,[string]$ApprovedVersion,
 [ValidateSet('x64','arm64')][string]$Architecture='x64',
 [switch]$RequireAuthenticode,[string]$PublisherCommonName,[string]$PublisherOrganization)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$origin='https://agent.sikkerheit.vardahei.tech'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$os=Get-CimInstance Win32_OperatingSystem
$arch=[Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
if(-not $arch){$arch=[Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE')}
$services=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -in @('AteraAgent','Sikkerheit.Agent')}|
 Select-Object Name,State,StartMode,StartName)
$https=@{status='unavailable';defaultCertificateTrust=$true;agentSchemaResponded=$false}
if(-not $Offline){try{
 $request=[Net.HttpWebRequest]::Create($origin+'/api/v1/agent/challenges')
 $request.Method='POST';$request.ContentType='application/json';$request.Timeout=15000
 $bytes=[Text.Encoding]::UTF8.GetBytes('{}');$request.ContentLength=$bytes.Length
 $stream=$request.GetRequestStream();try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
 try{$response=$request.GetResponse()}catch [Net.WebException]{if(-not $_.Exception.Response){throw};$response=$_.Exception.Response}
 try{$https=@{status='responded';httpStatus=[int]$response.StatusCode;defaultCertificateTrust=$true;agentSchemaResponded=([int]$response.StatusCode -eq 422)}}finally{$response.Close()}
}catch{$https=@{status='unavailable';reason='https_failed';defaultCertificateTrust=$true;agentSchemaResponded=$false}}}
else{$https=@{status='not_checked';reason='offline_requested';defaultCertificateTrust=$true;agentSchemaResponded=$false}}
$artifact=@{status='not_supplied';approved=$false}
if($MsiPath){
 # Load the same approval checks as installation; do not stage, install or read the enrollment key.
 . (Join-Path $PSScriptRoot 'Sikkerheit-Rmm.ps1') -MsiPath $MsiPath -ApprovedSha256 $ApprovedSha256 -ApprovedVersion $ApprovedVersion `
  -Architecture $Architecture -RequireAuthenticode:$RequireAuthenticode -PublisherCommonName $PublisherCommonName -PublisherOrganization $PublisherOrganization
 try{
  Test-Arguments
  if(-not(Test-Path -LiteralPath $MsiPath -PathType Leaf)){Stop-Rmm 30 'msi_missing'}
  Assert-ApprovedMsi $MsiPath
  $artifact=@{status='approved';approved=$true;sha256=Get-FileSha256 $MsiPath;version=$ApprovedVersion;architecture=$Architecture}
 }catch{
  if(-not $_.Exception.Data.Contains('RmmCode')){throw}
  $artifact=@{status='refused';approved=$false;code=[int]$_.Exception.Data['RmmCode'];reason=[string]$_.Exception.Data['RmmReason']}
 }
}
$system=$identity.User.Value -eq 'S-1-5-18'
$supportedShape=$os.ProductType -eq 1 -and (($Architecture -eq 'x64' -and $arch -eq 'AMD64' -and [int]$os.BuildNumber -ge 17763) -or
 ($Architecture -eq 'arm64' -and $arch -eq 'ARM64' -and [int]$os.BuildNumber -ge 22000))
[ordered]@{
 schemaVersion=2;readOnly=$true;offline=[bool]$Offline;origin=$origin;utc=[DateTime]::UtcNow.ToString('o');sid=$identity.User.Value;
 runningAsSystem=$system;os=$os.Caption;version=$os.Version;build=$os.BuildNumber;architecture=$arch;
 boot=$os.LastBootUpTime.ToUniversalTime().ToString('o');nativeClientShape=$supportedShape;
 services=$services;https=$https;artifact=$artifact;signatureRequired=[bool]$RequireAuthenticode;
 readyForArtifactTest=($system -and $supportedShape -and $https.agentSchemaResponded -and $artifact.approved);
 enrollmentTestPassed=$false;ateraExecutionVerified=$false;
 note='Internal deployment uses approved SHA/version/architecture; Authenticode is optional. Atera execution needs its device/job record; enrollment secrecy and OS policy are separate checks.'
}|ConvertTo-Json -Depth 6
