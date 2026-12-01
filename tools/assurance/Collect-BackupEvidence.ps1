#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only collector of backup job results from the Windows event logs (docs/dev/revision-report-plan.md, stage 1).

.DESCRIPTION
  Runs as SYSTEM on a client server, normally from an Atera Automation Profile once a day. It reads only the results of
  backup jobs that the products write to their own event logs and builds a backup-evidence-v1 document, the format of
  tools/assurance/backup_import.py:
    veeam-vbr     Veeam Backup & Replication, log "Veeam Backup": 190 backup/replication, 490 backup copy, 790 agent jobs
                  managed by the backup server;
    veeam-agent   Veeam Agent for Windows, log "Veeam Agent": 190;
    wsb           Windows Server Backup, log Microsoft-Windows-Backup: 4 success; 5, 9, 49, 517, 521, 561 failure.
  Azure Backup (MARS) and SQL Backup Master are not read until their events are confirmed on a real server.

  Per job: id "<product>:<host>:<job>" (lower case, other characters replaced, at most 120), the last attempt, its status
  and the last success. Veeam "Warning" means that the job finished and created a restore point, so it counts as a success.
  Retention, immutability and restore tests are not in the logs: they stay null/unknown and are declared in the portal.
  Paths, file names, user names and event texts are never written out.

  -OutputPath writes the document to a new file (offline: import it with backup_import.py). -Upload posts it to the
  service; the upload key comes ONLY from the process environment variable named by -KeyVariable (an Atera secret
  variable), never from a parameter, and is not echoed.
  The only output line is "SIKKERHEIT-BACKUP result=<ok|refused|failed> code=<n> reason=<word> workloads=<n>".
  Exit codes: 0 ok; 10 invalid arguments; 30 key variable empty; 31 key format invalid; 40 upload refused;
  41 upload failed; 60 unexpected error.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$OrganizationId,
    [string]$OutputPath,
    [switch]$Upload,
    [string]$ServerUrl = 'https://agent.sikkerheit.vardahei.tech',
    [string]$KeyVariable = 'SIKKERHEIT_BACKUP_UPLOAD_KEY',
    [ValidateRange(1, 31)][int]$LookbackDays = 8,
    [string]$HostName = $env:COMPUTERNAME,
    [datetime]$Now = [datetime]::UtcNow
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Result([string]$Result, [int]$Code, [string]$Reason, [int]$Workloads) {
    Write-Output "SIKKERHEIT-BACKUP result=$Result code=$Code reason=$Reason workloads=$Workloads"
    exit $Code
}

$Sources = @(
    @{ Product = 'veeam-vbr'; Log = 'Veeam Backup'; Ids = @(190, 490, 790) },
    @{ Product = 'veeam-agent'; Log = 'Veeam Agent'; Ids = @(190) },
    @{ Product = 'wsb'; Log = 'Microsoft-Windows-Backup'; Ids = @(4, 5, 9, 49, 517, 521, 561) }
)
$WsbFailures = @(5, 9, 49, 517, 521, 561)

function ConvertTo-Reference([string]$Value) {
    $text = ($Value.ToLowerInvariant() -replace '[^a-z0-9_.:-]+', '-') -replace '-{2,}', '-'
    return $text.Trim('-')
}

function ConvertTo-Utc([datetime]$Value) {
    return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

# Events of one log; a product that is not installed has no log and simply adds nothing.
function Read-Events([hashtable]$Source, [datetime]$Since) {
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = $Source.Log; Id = $Source.Ids; StartTime = $Since } -ErrorAction Stop)
    } catch {
        $id = [string]$_.FullyQualifiedErrorId
        if ($id -like 'NoMatchingEventsFound*' -or $id -like 'NoMatchingLogsFound*') { return @() }
        throw
    }
}

function Get-EventData($Record, [string]$Name) {
    try { $xml = [xml]$Record.ToXml() } catch { return $null }
    # Real event XML carries the events namespace; local-name() matches with and without it.
    foreach ($node in @($xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
        if ($node.GetAttribute('Name') -eq $Name) { return $node.InnerText }
    }
    return $null
}

# The job and its result: named event data when the product writes it, otherwise the documented message form
# "... job 'NAME' finished with STATE." Anything else is not a job result.
function Get-VeeamResult($Record) {
    $name = Get-EventData $Record 'JobName'
    $code = Get-EventData $Record 'JobResult'
    $state = switch ($code) { '0' { 'success' } '1' { 'success' } '2' { 'failed' } default { $null } }
    if (-not $name -or -not $state) {
        $match = [regex]::Match([string]$Record.Message, "['""](?<name>[^'""]{1,200})['""]\s+finished with\s+['""]?(?<state>Success|Warning|Failed)",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (-not $match.Success) { return $null }
        $name = $match.Groups['name'].Value
        $state = if ($match.Groups['state'].Value -ieq 'Failed') { 'failed' } else { 'success' }
    }
    return @{ Job = $name; Status = $state }
}

function Get-Workloads([string]$HostReference, [datetime]$Since) {
    $complete = $true
    $jobs = @{}
    foreach ($source in $Sources) {
        try { $events = Read-Events $source $Since }
        catch { $complete = $false; continue }
        foreach ($record in $events) {
            if ($source.Product -eq 'wsb') {
                $result = @{ Job = 'scheduled'; Status = $(if ($WsbFailures -contains [int]$record.Id) { 'failed' } else { 'success' }) }
            } else {
                $result = Get-VeeamResult $record
                if ($null -eq $result) { $complete = $false; continue }
            }
            $id = ConvertTo-Reference "$($source.Product):${HostReference}:$($result.Job)"
            if ($id.Length -gt 120 -or $id.Length -eq 0) { $complete = $false; continue }
            $at = [datetime]$record.TimeCreated
            if (-not $jobs.ContainsKey($id)) { $jobs[$id] = @{ AttemptAt = $null; Status = 'unknown'; SuccessAt = $null } }
            $job = $jobs[$id]
            if ($null -eq $job.AttemptAt -or $at -gt $job.AttemptAt) { $job.AttemptAt = $at; $job.Status = $result.Status }
            if ($result.Status -eq 'success' -and ($null -eq $job.SuccessAt -or $at -gt $job.SuccessAt)) { $job.SuccessAt = $at }
        }
    }
    $rows = @(foreach ($id in ($jobs.Keys | Sort-Object)) {
        $job = $jobs[$id]
        [ordered]@{ id = $id; lastSuccessAt = $(if ($job.SuccessAt) { ConvertTo-Utc $job.SuccessAt } else { $null });
            lastAttemptAt = ConvertTo-Utc $job.AttemptAt; lastAttemptStatus = $job.Status; retentionDays = $null; immutable = $null;
            lastRestoreTestAt = $null; lastRestoreTestResult = 'unknown' }
    })
    if ($rows.Count -gt 2000) { throw 'Workload limit exceeded.' }
    return @{ Complete = $complete; Rows = $rows }
}

try {
    if (-not $Upload -and -not $OutputPath) { Write-Result 'refused' 10 'no_output' 0 }
    if ($OutputPath -and (Test-Path -LiteralPath $OutputPath)) { Write-Result 'refused' 10 'output_exists' 0 }
    $hostReference = ConvertTo-Reference ([string]$HostName)
    if (-not $hostReference) { Write-Result 'refused' 10 'host_invalid' 0 }
    $uri = $null
    if ($Upload) {
        $uri = [uri]($ServerUrl.TrimEnd('/') + '/api/v1/agent/backup-evidence')
        if ($uri.Scheme -ne 'https') { Write-Result 'refused' 10 'server_not_https' 0 }
    }
    $nowUtc = $Now.ToUniversalTime()
    $collected = Get-Workloads $hostReference $nowUtc.AddDays(-$LookbackDays)
    $document = [ordered]@{ schemaVersion = 'backup-evidence-v1'; organizationId = $OrganizationId.ToString();
        provider = 'windows-eventlog'; observedAt = ConvertTo-Utc $nowUtc; complete = $collected.Complete; workloads = $collected.Rows }
    $json = ConvertTo-Json -InputObject $document -Depth 5 -Compress
    if ($OutputPath) { [System.IO.File]::WriteAllText($OutputPath, $json + "`n", [System.Text.UTF8Encoding]::new($false)) }
    if ($Upload) {
        $key = [Environment]::GetEnvironmentVariable($KeyVariable, 'Process')
        if ([string]::IsNullOrEmpty($key)) { Write-Result 'refused' 30 'key_missing' $collected.Rows.Count }
        if ($key -notmatch '^sikb_[A-Za-z0-9_-]{43}$') { Write-Result 'refused' 31 'key_invalid' $collected.Rows.Count }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try {
            Invoke-RestMethod -Method Post -Uri $uri -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json)) `
                -Headers @{ Authorization = "BackupUpload $key" } -UseBasicParsing -TimeoutSec 60 | Out-Null
        } catch {
            $status = $null
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if ($status -ge 400 -and $status -lt 500) { Write-Result 'refused' 40 "http_$status" $collected.Rows.Count }
            Write-Result 'failed' 41 'upload_failed' $collected.Rows.Count
        } finally { $key = $null }
    }
    Write-Result 'ok' 0 $(if ($collected.Complete) { 'complete' } else { 'partial' }) $collected.Rows.Count
} catch {
    # Only the type of the error: messages may carry paths or names from the server.
    [Console]::Error.WriteLine('unexpected: ' + $_.Exception.GetType().Name)
    Write-Result 'failed' 60 'unexpected' 0
}
