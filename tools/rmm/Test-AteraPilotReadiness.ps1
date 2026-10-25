#Requires -Version 5.1
<# Read-only Atera preflight. Never installs an agent or reads an enrollment key. #>
param([string]$MsiPath)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$origin='https://agent.sikkerheit.vardahei.tech'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$os=Get-CimInstance Win32_OperatingSystem
$arch=[Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
if(-not $arch){$arch=[Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE')}
$services=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -in @('AteraAgent','Sikkerheit.Agent')}|
 Select-Object Name,State,StartMode,StartName)
$https=@{status='unavailable';defaultCertificateTrust=$true}
try{
 $request=[Net.HttpWebRequest]::Create($origin+'/api/v1/agent/challenges')
 $request.Method='POST';$request.ContentType='application/json';$request.Timeout=15000
 $bytes=[Text.Encoding]::UTF8.GetBytes('{}');$request.ContentLength=$bytes.Length
 $stream=$request.GetRequestStream();try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
 try{$response=$request.GetResponse()}catch [Net.WebException]{if(-not $_.Exception.Response){throw};$response=$_.Exception.Response}
 try{$https=@{status='responded';httpStatus=[int]$response.StatusCode;defaultCertificateTrust=$true;agentSchemaResponded=([int]$response.StatusCode -eq 422)}}finally{$response.Close()}
}catch{$https=@{status='unavailable';reason='https_failed';defaultCertificateTrust=$true}}
$signature=@{status='not_supplied';trustedTimestamp=$false}
if($MsiPath){
 if(-not(Test-Path -LiteralPath $MsiPath -PathType Leaf)){throw 'MSI file missing'}
 $s=Get-AuthenticodeSignature -LiteralPath $MsiPath
 $signature=@{status=$s.Status.ToString();trustedTimestamp=($s.Status -eq 'Valid' -and $null -ne $s.TimeStamperCertificate);
  sha256=(Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant();publisher=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null}}
}
$system=$identity.User.Value -eq 'S-1-5-18'
$supportedShape=$os.ProductType -eq 1 -and $arch -eq 'AMD64' -and [int]$os.BuildNumber -ge 17763
[ordered]@{
 schemaVersion=1;readOnly=$true;origin=$origin;utc=[DateTime]::UtcNow.ToString('o');sid=$identity.User.Value;
 runningAsSystem=$system;os=$os.Caption;version=$os.Version;build=$os.BuildNumber;architecture=$arch;
 boot=$os.LastBootUpTime.ToUniversalTime().ToString('o');nativeX64ClientShape=$supportedShape;
 services=$services;https=$https;artifact=$signature;
 readyForSignedArtifactTest=($system -and $supportedShape -and $https.agentSchemaResponded -and $signature.trustedTimestamp);
 enrollmentTestPassed=$false;ateraExecutionVerified=$false;
 note='Atera execution must be corroborated by its device/job record. OS vendor support, publisher CN/O, approved version/SHA and enrollment secrecy are separate release gates.'
}|ConvertTo-Json -Depth 6
