param([Parameter(Mandatory=$true)][string]$OutDir)
$rule='Sikkerheit-Fault-Block-Agent'; $exe='C:\Program Files\Sikkerheit\Agent\Sikkerheit.Agent.exe'
$r=[ordered]@{}
try {
  & netsh.exe advfirewall firewall add rule name=$rule dir=out action=block program="$exe" enable=yes profile=any | Out-Null
  $r.shown=(& netsh.exe advfirewall firewall show rule name=$rule) -join ' | '
  $r.verifyNow=(& $exe --verify-now) -join ' '; $r.verifyExit=$LASTEXITCODE
  Start-Sleep -Seconds 5
} finally {
  & netsh.exe advfirewall firewall delete rule name=$rule | Out-Null
  $r.after=(& netsh.exe advfirewall firewall show rule name=$rule 2>&1) -join ' '
  $r|ConvertTo-Json|Set-Content (Join-Path $OutDir 'result.json') -Encoding UTF8
}
