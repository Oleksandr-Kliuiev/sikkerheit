# Dead-man switch: removes the fault firewall rule regardless of the main worker.
param([Parameter(Mandatory=$true)][string]$OutDir)
& netsh.exe advfirewall firewall delete rule name='Sikkerheit-Fault-Block-Agent' 2>&1 | Set-Content (Join-Path $OutDir 'result.json')
