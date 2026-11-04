#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only collector of Active Directory users and computers for SYS-011/SYS-012 (docs/dev/revision-report-plan.md, stage 3).

.DESCRIPTION
  Runs as SYSTEM on a domain controller, normally from an Atera Automation Profile once a day. It only reads the directory
  with the ActiveDirectory module and builds a directory-evidence-v1 document (05 «Данные каталога AD»):
    users      objectGUID, sAMAccountName, Enabled, lastLogonTimestamp, whenCreated, PasswordNeverExpires and whether the
               account is a direct or nested member of Domain Admins, Enterprise Admins (forest root only) or the domain
               Administrators group;
    computers  objectGUID, sAMAccountName without "$", Enabled, lastLogonTimestamp, whenCreated, OperatingSystem.
  Passwords, hashes, other groups, full names, mail and phone numbers are never read or written (04 «Данные каталога AD»).
  More than 5000 users or computers, or a failed group read, makes the document partial (complete=false).

  -OutputPath writes the document to a new file. -Upload posts it to the service with the organization upload key, which
  comes ONLY from the process environment variable named by -KeyVariable (an Atera secret variable), never from a
  parameter, and is not echoed. The only output line is
  "SIKKERHEIT-DIRECTORY result=<ok|refused|failed> code=<n> reason=<word> users=<n> computers=<n>".
  Exit codes: 0 ok; 10 invalid arguments; 20 ActiveDirectory module missing; 30 key variable empty; 31 key format invalid;
  40 upload refused; 41 upload failed; 60 unexpected error.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$OrganizationId,
    [string]$OutputPath,
    [switch]$Upload,
    [string]$ServerUrl = 'https://agent.sikkerheit.vardahei.tech',
    [string]$KeyVariable = 'SIKKERHEIT_BACKUP_UPLOAD_KEY',
    [datetime]$Now = [datetime]::UtcNow
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Limit = 5000

function Write-Result([string]$Result, [int]$Code, [string]$Reason, [int]$Users, [int]$Computers) {
    Write-Output "SIKKERHEIT-DIRECTORY result=$Result code=$Code reason=$Reason users=$Users computers=$Computers"
    exit $Code
}

function ConvertTo-Utc($Value) {
    if ($null -eq $Value) { return $null }
    return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

# lastLogonTimestamp is a FILETIME; 0 or absent means the account has never signed in (as far as the replicated value knows).
function ConvertFrom-FileTime($Value) {
    if ($null -eq $Value -or [int64]$Value -le 0) { return $null }
    return ConvertTo-Utc ([datetime]::FromFileTimeUtc([int64]$Value))
}

# A safe text of the contract: no control or direction characters and no angle brackets; at most $Max characters.
function ConvertTo-SafeText([string]$Value, [int]$Max) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $text = ($Value -replace '[\x00-\x1F\x7F-\x9F\u200B-\u200F\u202A-\u202E\u2066-\u2069<>]', '').Trim()
    if ($text.Length -gt $Max) { $text = $text.Substring(0, $Max) }
    if ($text.Length -eq 0) { return $null }
    return $text
}

function Get-PrivilegedIds($Domain) {
    $complete = $true
    $ids = New-Object 'System.Collections.Generic.HashSet[string]'
    $groups = @("$($Domain.DomainSID.Value)-512", 'S-1-5-32-544')
    if ($Domain.DNSRoot -eq $Domain.Forest) { $groups += "$($Domain.DomainSID.Value)-519" }
    foreach ($sid in $groups) {
        try {
            foreach ($member in @(Get-ADGroupMember -Identity $sid -Recursive -ErrorAction Stop)) {
                if ($member.objectClass -eq 'user') { [void]$ids.Add(([guid]$member.ObjectGUID).ToString()) }
            }
        } catch { $complete = $false }
    }
    return @{ Ids = $ids; Complete = $complete }
}

try {
    if (-not $Upload -and -not $OutputPath) { Write-Result 'refused' 10 'no_output' 0 0 }
    if ($OutputPath -and (Test-Path -LiteralPath $OutputPath)) { Write-Result 'refused' 10 'output_exists' 0 0 }
    $uri = $null
    if ($Upload) {
        $uri = [uri]($ServerUrl.TrimEnd('/') + '/api/v1/agent/directory-evidence')
        if ($uri.Scheme -ne 'https') { Write-Result 'refused' 10 'server_not_https' 0 0 }
    }
    if (-not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) {
        try { Import-Module ActiveDirectory -ErrorAction Stop } catch { Write-Result 'failed' 20 'ad_module_missing' 0 0 }
    }
    $domain = Get-ADDomain -ErrorAction Stop
    $privileged = Get-PrivilegedIds $domain
    $complete = $privileged.Complete
    $userRows = @(Get-ADUser -Filter * -Properties lastLogonTimestamp, whenCreated, PasswordNeverExpires -ErrorAction Stop)
    $computerRows = @(Get-ADComputer -Filter * -Properties lastLogonTimestamp, whenCreated, OperatingSystem -ErrorAction Stop)
    if ($userRows.Count -gt $Limit -or $computerRows.Count -gt $Limit) { $complete = $false }
    $users = @(foreach ($user in ($userRows | Select-Object -First $Limit)) {
        $id = ([guid]$user.ObjectGUID).ToString()
        $name = ConvertTo-SafeText ([string]$user.SamAccountName) 256
        if (-not $name) { $complete = $false; continue }
        [ordered]@{ id = $id; name = $name; enabled = [bool]$user.Enabled; lastLogonAt = ConvertFrom-FileTime $user.lastLogonTimestamp;
            createdAt = ConvertTo-Utc $user.whenCreated; privileged = $privileged.Ids.Contains($id);
            passwordNeverExpires = $(if ($null -eq $user.PasswordNeverExpires) { $null } else { [bool]$user.PasswordNeverExpires }) }
    })
    $computers = @(foreach ($computer in ($computerRows | Select-Object -First $Limit)) {
        $name = ConvertTo-SafeText (([string]$computer.SamAccountName).TrimEnd('$')) 256
        if (-not $name) { $complete = $false; continue }
        [ordered]@{ id = ([guid]$computer.ObjectGUID).ToString(); name = $name; enabled = [bool]$computer.Enabled;
            lastLogonAt = ConvertFrom-FileTime $computer.lastLogonTimestamp; createdAt = ConvertTo-Utc $computer.whenCreated;
            operatingSystem = ConvertTo-SafeText ([string]$computer.OperatingSystem) 120 }
    })
    $document = [ordered]@{ schemaVersion = 'directory-evidence-v1'; organizationId = $OrganizationId.ToString();
        domain = ([string]$domain.DNSRoot).ToLowerInvariant(); observedAt = ConvertTo-Utc $Now; complete = $complete;
        users = $users; computers = $computers }
    $json = ConvertTo-Json -InputObject $document -Depth 5 -Compress
    if ($OutputPath) { [System.IO.File]::WriteAllText($OutputPath, $json + "`n", [System.Text.UTF8Encoding]::new($false)) }
    if ($Upload) {
        $key = [Environment]::GetEnvironmentVariable($KeyVariable, 'Process')
        if ([string]::IsNullOrEmpty($key)) { Write-Result 'refused' 30 'key_missing' $users.Count $computers.Count }
        if ($key -notmatch '^sikb_[A-Za-z0-9_-]{43}$') { Write-Result 'refused' 31 'key_invalid' $users.Count $computers.Count }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try {
            Invoke-RestMethod -Method Post -Uri $uri -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($json)) `
                -Headers @{ Authorization = "BackupUpload $key" } -UseBasicParsing -TimeoutSec 120 | Out-Null
        } catch {
            $status = $null
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            if ($status -ge 400 -and $status -lt 500) { Write-Result 'refused' 40 "http_$status" $users.Count $computers.Count }
            Write-Result 'failed' 41 'upload_failed' $users.Count $computers.Count
        } finally { $key = $null }
    }
    Write-Result 'ok' 0 $(if ($complete) { 'complete' } else { 'partial' }) $users.Count $computers.Count
} catch {
    # Only the type of the error: messages may carry names from the directory.
    [Console]::Error.WriteLine('unexpected: ' + $_.Exception.GetType().Name)
    Write-Result 'failed' 60 'unexpected' 0 0
}
