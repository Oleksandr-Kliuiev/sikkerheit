# Candidate runtime launcher. Verify the published archive digest before extraction.
# ExpectedManifestSha256 must come from the release channel, not from an adjacent file.
[CmdletBinding(DefaultParameterSetName = 'Verify')]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifestSha256,
    [Parameter(ParameterSetName = 'Verify')][switch]$VerifyOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'Qualify')][switch]$QualifyConsole,
    [Parameter(Mandatory = $true, ParameterSetName = 'Run')][switch]$Run,
    [Parameter(Mandatory = $true, ParameterSetName = 'Run')][switch]$EngagementApproved,
    [Parameter(ParameterSetName = 'Run')][Guid]$OrganizationId = [Guid]::Empty,
    [Parameter(ParameterSetName = 'Run')][string]$SessionRequest,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('nb', 'nn', 'en')][string]$Language = 'nb'
)
function Get-PasswordAuditRunArguments {
    # Pure routing only: this function never grants engagement approval or runs code.
    param(
        [Guid]$OrganizationId = [Guid]::Empty,
        [string]$SessionRequest,
        [ValidateSet('nb', 'nn', 'en')][string]$Language = 'nb',
        [bool]$LanguageExplicit = $false
    )
    $hasOrganization = $OrganizationId -ne [Guid]::Empty
    $hasRequest = -not [string]::IsNullOrEmpty($SessionRequest)
    if ($hasOrganization -eq $hasRequest -or ($hasRequest -and $LanguageExplicit)) {
        throw 'runtime_session_binding_required'
    }
    if ($hasRequest) {
        # Public Downloads metadata is parsed by Python, never as PowerShell code.
        if ($SessionRequest -notmatch '^[A-Za-z]:\\' -or $SessionRequest.Length -gt 4096 -or
            $SessionRequest -match '["\x00-\x1f\x7f]' -or $SessionRequest.EndsWith('\')) {
            throw 'runtime_invalid_request_path'
        }
        return ' --session-request "' + $SessionRequest + '"'
    }
    return ' --organization-id ' + $OrganizationId.ToString() + ' --language ' + $Language
}
$ErrorActionPreference = 'Stop'
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'runtime_windows_required' }
    if ($Run) {
        $bindingArguments = Get-PasswordAuditRunArguments -OrganizationId $OrganizationId -SessionRequest $SessionRequest `
            -Language $Language -LanguageExplicit $PSBoundParameters.ContainsKey('Language')
    }
    $root = [IO.Path]::GetFullPath($PSScriptRoot)
    if ($root -notmatch '^[A-Za-z]:\\' -or $root.Length -gt 160 -or $root.Substring(2) -match '[<>:"|?*]') {
        throw 'runtime_local_unambiguous_path_required'
    }
    $trusted = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')
    function Assert-PrivateCodeWriteAccess([string]$Path) {
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($owner -notin $trusted -or $null -eq $raw.DiscretionaryAcl) { throw 'runtime_unsafe_write_access' }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                ([int64]$rule.FileSystemRights -band 0xD0156) -ne 0 -and $rule.IdentityReference.Value -notin $trusted) {
                throw 'runtime_unsafe_write_access'
            }
        }
    }
    # Directory handles prevent ancestor replacement. Files are held without write/delete sharing
    # through verification and child exit. Code is public; only local integrity is claimed here.
    if (-not ('SikkerheitPasswordRuntime.HeldPath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace SikkerheitPasswordRuntime {
public static class HeldPath {
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint attributes; public System.Runtime.InteropServices.ComTypes.FILETIME created, accessed, written;
  public uint volume, sizeHigh, sizeLow, links, indexHigh, indexLow;
 }
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
  uint creation, uint flags, IntPtr template);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info info);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder text, uint size, uint flags);
 public static SafeFileHandle Open(string path, bool directory) {
  var h=CreateFileW(path, directory?0x20080u:0x80020080u, directory?3u:1u, IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  try {
   Info i; var buffer=new StringBuilder(512);
   if(h.IsInvalid || !GetFileInformationByHandle(h,out i) || (i.attributes & 0x1400)!=0 ||
     ((i.attributes & 16)!=0)!=directory || (!directory && i.links!=1)) throw new IOException("runtime_unsafe_object");
   uint size=GetFinalPathNameByHandleW(h,buffer,512,0);
   if(size==0 || size>=512 || !String.Equals(buffer.ToString().TrimEnd('\\'),("\\\\?\\"+path).TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))
     throw new IOException("runtime_path_changed");
   return h;
  } catch { h.Dispose(); throw; }
 }
}}
'@
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -cne 'NTFS') { throw 'runtime_fixed_ntfs_required' }
    $directories = [Collections.Generic.List[string]]::new()
    $part = [IO.DirectoryInfo]::new($root)
    while ($null -ne $part) { $directories.Insert(0, $part.FullName); $part = $part.Parent }
    foreach ($directory in $directories) { $held.Add([SikkerheitPasswordRuntime.HeldPath]::Open($directory, $true)) }
    Assert-PrivateCodeWriteAccess $root
    $manifestPath = Join-Path $root 'manifest.json'
    $manifestStream = [IO.FileStream]::new([SikkerheitPasswordRuntime.HeldPath]::Open($manifestPath, $false), [IO.FileAccess]::Read)
    $held.Add($manifestStream)
    Assert-PrivateCodeWriteAccess $manifestPath
    if ($manifestStream.Length -gt 262144) { throw 'runtime_manifest_size' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($sha.ComputeHash($manifestStream))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    if ($actual -cne $ExpectedManifestSha256) { throw 'runtime_manifest_digest_mismatch' }
    $manifestStream.Position = 0
    $reader = [IO.StreamReader]::new($manifestStream, [Text.Encoding]::UTF8, $true, 4096, $true)
    try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    if ($manifest.schemaVersion -cne 'password-runtime-bundle-v2') { throw 'runtime_manifest_schema' }
    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void]$expected.Add('manifest.json')
    $allowedDirectories = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void]$allowedDirectories.Add($root)
    foreach ($property in $manifest.files.PSObject.Properties) {
        $name = $property.Name
        if ($name -notmatch '^[A-Za-z0-9_./-]{1,180}$' -or $name -match '(^/|//|(^|/)\.\.?(/|$))' -or -not $expected.Add($name)) {
            throw 'runtime_invalid_member'
        }
        $path = Join-Path $root $name.Replace('/', '\')
        $parent = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($path))
        while ($null -ne $parent -and $parent.FullName.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            if ($allowedDirectories.Add($parent.FullName)) {
                $held.Add([SikkerheitPasswordRuntime.HeldPath]::Open($parent.FullName, $true))
                Assert-PrivateCodeWriteAccess $parent.FullName
            }
            $parent = $parent.Parent
        }
        $stream = [IO.FileStream]::new([SikkerheitPasswordRuntime.HeldPath]::Open($path, $false), [IO.FileAccess]::Read)
        $held.Add($stream)
        Assert-PrivateCodeWriteAccess $path
        if ($stream.Length -ne $property.Value.size -or $stream.Length -gt 33554432) { throw 'runtime_file_size_mismatch' }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $actual = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
        if ($actual -cne $property.Value.sha256) { throw 'runtime_file_digest_mismatch' }
    }
    # Enumerate only held, expected directories; never recurse into an unknown junction.
    foreach ($directory in $allowedDirectories) {
        foreach ($item in Get-ChildItem -LiteralPath $directory -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'runtime_link_refused' }
            if ($item.PSIsContainer) {
                if (-not $allowedDirectories.Contains($item.FullName)) { throw 'runtime_unexpected_object' }
            } elseif (-not $expected.Contains($item.FullName.Substring($root.Length + 1).Replace('\', '/'))) {
                throw 'runtime_unexpected_file'
            }
        }
    }
    $python = Join-Path $root 'runtime\python.exe'
    $signature = Get-AuthenticodeSignature -LiteralPath $python
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|, )O=Python Software Foundation(?:,|$)') {
        throw 'runtime_psf_authenticode_required'
    }
    $mode = if ($QualifyConsole) { '--qualify-console' } elseif ($Run) { '--run' } else { '--verify-only' }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $python
    $info.WorkingDirectory = Join-Path $root 'runtime'
    $info.UseShellExecute = $false
    $info.Arguments = '-I -S -B -X utf8 "' + (Join-Path $root 'app\password_audit\runtime_entry.py') + '" ' +
        $mode + ' --manifest-sha256 ' + $ExpectedManifestSha256
    if ($Run) {
        if (-not $EngagementApproved) { throw 'runtime_engagement_approval_required' }
        $info.Arguments += ' --engagement-approved' + $bindingArguments
    }
    $info.EnvironmentVariables.Clear()
    foreach ($key in @('SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA')) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($null -ne $value) { $info.EnvironmentVariables[$key] = $value }
    }
    $info.EnvironmentVariables['PATH'] = (Join-Path $root 'runtime') + ';' + (Join-Path $env:SystemRoot 'System32')
    $process = [Diagnostics.Process]::Start($info)
    try { $process.WaitForExit(); $code = $process.ExitCode } finally { $process.Dispose() }
} catch {
    # Do not expose exception messages (which can include user paths or external command output).
    [Console]::Error.WriteLine('password_runtime_failed: runtime_preflight_failed')
    $code = 1
} finally {
    for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}
exit $code
