#Requires -Version 5.1
# Only receipts and due-time acceleration for this owned data directory; never rewrites batch bodies.
Add-Type -TypeDefinition @'
public static class LabHex {
    public static byte[] Bytes(string hex) {
        byte[] bytes=new byte[hex.Length/2];
        for(int i=0;i<bytes.Length;i++) bytes[i]=System.Convert.ToByte(hex.Substring(i*2,2),16);
        return bytes;
    }
}
'@
function Get-ResilienceSnapshot {
    $s=Get-VpsSnapshot
    # PS5.1 emits the parsed array as one pipeline object; do not wrap it in @(...).
    $rows=[MsiLabSqlite]::Execute(($script:Data+'\agent.db'),"SELECT json_group_array(json_object('scanId',scan_id,'sequence',sequence,'hex',hex(body),'bytes',bytes)) FROM (SELECT * FROM batch ORDER BY sequence)")|ConvertFrom-Json
    $proofs=@()
    foreach($row in $rows){
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$hash=([BitConverter]::ToString($sha.ComputeHash([LabHex]::Bytes($row.hex)))).Replace('-','').ToLowerInvariant()}
        finally{$sha.Dispose()}
        $proofs+= [ordered]@{scanId=$row.scanId;sequence=[long]$row.sequence;bytes=[long]$row.bytes;sha256=$hash}
    }
    $s.queueProofs=$proofs
    $s.backoff=[MsiLabSqlite]::Execute(($script:Data+'\agent.db'),"SELECT json_group_object(key,value) FROM kv WHERE key IN ('backoffUntil','backoffFailures','backoffOperation','backoffReturn')")|ConvertFrom-Json
    return $s
}
function Assert-ResilienceContinuity($Before,$After,[string]$Name) {
    Assert-Vps $Name ($Before.installationId -ceq $After.installationId -and $Before.state.deviceId -eq $After.state.deviceId -and
        $Before.key.proofs[0].thumbprint -ceq $After.key.proofs[0].thumbprint -and $Before.dpapiSha256 -ceq $After.dpapiSha256 -and
        $After.dpapiDecrypts -and [int]$Before.state.lastAssignedSequence -eq [int]$After.state.lastAssignedSequence -and
        ($Before.queueProofs|ConvertTo-Json -Compress) -ceq ($After.queueProofs|ConvertTo-Json -Compress))
}
function Reset-ResilienceRetry {
    [void](Assert-VpsService)
    Stop-Service Sikkerheit.Agent
    # Only shorten a proven lab retry deadline. No clocks, state, sequence or body changes.
    [void][MsiLabSqlite]::Execute(($script:Data+'\agent.db'),"DELETE FROM kv WHERE key='backoffUntil'")
    Start-Service Sikkerheit.Agent
    [void](Wait-LabAgent)
}
function Wait-ResilienceQueue([int]$Sequence,[int]$Count) {
    Wait-Vps ('native queue sequence '+$Sequence) {
        $s=Get-VpsSnapshot
        [int]$s.state.lastAssignedSequence -eq $Sequence -and $s.queuedBatches -eq $Count -and $s.state.state -eq 'Backoff'
    } 180
}
