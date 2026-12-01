# Run from the intended user's ordinary console. No elevation, identity switching or policy bypass.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][Guid]$OrganizationId,
    [ValidateSet('nb', 'nn', 'en')][string]$Language = 'nb',
    [Parameter(Mandatory = $true)][string]$PythonPath
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'windows_required'
}
if ($PythonPath -notmatch '^[A-Za-z]:[\\/]' -or -not $PythonPath.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
    throw 'absolute_existing_python_path_required'
}
# Python -I ignores user site/PYTHONPATH; use an existing, trusted 64-bit Python 3.10+ interpreter.
& $PythonPath -I (Join-Path $PSScriptRoot 'session.py') --organization-id $OrganizationId.ToString() --language $Language
exit $LASTEXITCODE
