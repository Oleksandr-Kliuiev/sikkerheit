# Read-only snapshot of the installed agent: service, data directory names/sizes/hashes. No file contents are printed.
param([Parameter(Mandatory=$true)][string]$OutDir)
$ErrorActionPreference='Stop'
$svc=Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
$data='C:\ProgramData\Sikkerheit\Agent'
$files=Get-ChildItem $data -Recurse -File -Force -ErrorAction SilentlyContinue|ForEach-Object{
  [ordered]@{path=$_.FullName.Substring($data.Length+1);bytes=$_.Length;sha256=(Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash;modified=$_.LastWriteTimeUtc.ToString('o')}}
$acl=(& icacls.exe $data) -join ' | '
[ordered]@{at=[DateTime]::UtcNow.ToString('o');service=[ordered]@{state=$svc.State;pid=$svc.ProcessId;path=$svc.PathName;start=$svc.StartMode};
  bootUtc=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o');dataAcl=$acl;files=$files}|ConvertTo-Json -Depth 6|Set-Content (Join-Path $OutDir 'result.json') -Encoding UTF8
