param([Parameter(Mandatory=$true)][string]$OutDir)
$ErrorActionPreference='Stop'
. 'C:\Users\brukar\faults\Fault.Common.ps1'
Initialize-FaultSqlite $OutDir
Get-AgentState|ConvertTo-Json -Depth 5|Set-Content (Join-Path $OutDir 'result.json') -Encoding UTF8
