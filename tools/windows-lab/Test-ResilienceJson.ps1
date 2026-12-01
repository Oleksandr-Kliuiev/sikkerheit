#Requires -Version 5.1
# Standalone process only: exercises the actual queue-reader helper with two synthetic SQL rows.
param([string]$Common=(Join-Path $PSScriptRoot 'VpsResilience.Common.ps1'))
$ErrorActionPreference='Stop'
if('MsiLabSqlite' -as [type]){throw 'Fresh test process required'}
Add-Type -TypeDefinition @'
public static class MsiLabSqlite {
    public static string Execute(string file,string sql) {
        return sql.Contains("FROM kv") ? "{}" : "[{\"scanId\":\"a\",\"sequence\":2,\"hex\":\"7B7D\",\"bytes\":2},{\"scanId\":\"b\",\"sequence\":3,\"hex\":\"7B7D\",\"bytes\":2}]";
    }
}
'@
function Get-VpsSnapshot { return [ordered]@{queuedBatches=2} }
$script:Data='unused-synthetic-fixture'
. $Common
$snapshot=Get-ResilienceSnapshot
if($snapshot.queueProofs.Count -ne 2 -or ($snapshot.queueProofs.sequence -join ',') -ne '2,3'){throw 'Two-row native JSON regression'}
if(@($snapshot.queueProofs|Where-Object {$_.sha256 -ne '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'}).Count){throw 'Exact native byte SHA regression'}
@{passed=$true;ps=$PSVersionTable.PSVersion.ToString();rows=$snapshot.queueProofs.Count;sequences=$snapshot.queueProofs.sequence}|ConvertTo-Json -Compress
