#Requires -Version 5.1
# Helpers for the isolated MSI lifecycle lab. No credentials or live enrollment.
param([string]$FailureSource, [string]$FailureDestination)
function Invoke-LabMsi([string]$Arguments, [string]$Log) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = "$env:SystemRoot\System32\msiexec.exe"
    $start.Arguments = "$Arguments /qn /norestart REBOOT=ReallySuppress /l*v `"$Log`""
    $start.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (-not $process.WaitForExit(120000)) { throw 'MSI timed out; inspect the installer before continuing' }
        return $process.ExitCode
    } finally { $process.Dispose() }
}
function Read-LabProducts {
    @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq 'Sikkerheit Agent' })
}
function Wait-LabAgent {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $service = Get-CimInstance Win32_Service -Filter "Name='Sikkerheit.Agent'"
        if ($service.State -eq 'Stopped') { throw 'Installed agent stopped unexpectedly' }
        $ready = $service.State -eq 'Running' -and (Test-Path "$script:Data\installation.id") -and (Test-Path "$script:Data\agent.db")
    } until ($ready -or (Get-Date) -gt $deadline)
    if (-not $ready) { throw 'Installed agent not ready after 30 seconds' }
    if ($service.StartName -ne 'LocalSystem' -or $service.StartMode -ne 'Auto') { throw 'Service must be automatic LocalSystem' }
    return $service
}
function Assert-LabInstall([string]$Version, [string]$Payload, [string]$ExpectedProxy = '', [string]$ExpectedServerUrl = 'https://127.0.0.1:9') {
    $service = Wait-LabAgent
    $products = @(Read-LabProducts)
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -ne $Version) { throw 'Wrong or duplicate ARP product' }
    foreach ($file in @('Sikkerheit.Agent.exe','Sikkerheit.Agent.dll','Sikkerheit.Agent.Collectors.dll','Sikkerheit.Contracts.dll')) {
        if ((Get-FileHash "$script:Install\$file").Hash -ne (Get-FileHash "$Payload\$file").Hash) { throw "Wrong installed file: $file ($Version)" }
    }
    $dllVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo("$script:Install\Sikkerheit.Agent.dll").FileVersion
    if ($dllVersion -ne "$Version.0") { throw "Wrong actual binary version: $dllVersion" }
    $expectedArguments = '"--Agent:ServerUrl=' + $ExpectedServerUrl + '" "--Agent:Proxy=' + $ExpectedProxy + '"'
    if ($service.PathName -cne ('"' + $script:Install + '\Sikkerheit.Agent.exe" ' + $expectedArguments)) { throw 'Wrong service arguments after install/upgrade' }
    $recovery = (& "$env:SystemRoot\System32\sc.exe" qfailure Sikkerheit.Agent | Out-String)
    if (($recovery | Select-String -Pattern 'RESTART -- Delay = 60000' -AllMatches).Matches.Count -ne 3 -or
        (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent').FailureActionsOnNonCrashFailures -ne 1) { throw 'Service recovery changed during install/upgrade/rollback' }
    $acl = Get-Acl $script:Data
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if (-not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne 'S-1-5-18' -or $rules[0].FileSystemRights -ne 'FullControl') { throw 'Data ACL is not SYSTEM-only' }
    [ordered]@{version=$Version;binaryVersion=$dllVersion;productCode=$products[0].PSChildName;service=$service.State;account=$service.StartName;dataAclSystemOnly=$true;payloadHashesMatch=$true;recoveryVerified=$true;proxy=$ExpectedProxy}
}
function Initialize-LabSqlite([string]$LibraryPath) {
    # Use the protected lab payload, never the installed copy or a DLL from PATH.
    # An installed DLL would make Restart Manager close this test process during upgrades.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MsiLabSqlite {
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr LoadLibrary(string file);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_exec(IntPtr db, byte[] sql, Callback callback, IntPtr state, out IntPtr error);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_busy_timeout(IntPtr db, int milliseconds);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_close(IntPtr db);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern void sqlite3_free(IntPtr error);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Callback(IntPtr state, int count, IntPtr values, IntPtr names);
    static byte[] Utf8(string s) { return System.Text.Encoding.UTF8.GetBytes(s + "\0"); }
    public static string Execute(string file, string sql) {
        IntPtr db; if (sqlite3_open_v2(Utf8(file), out db, 2, IntPtr.Zero) != 0) throw new Exception("SQLite open failed");
        sqlite3_busy_timeout(db, 5000);
        string result = null;
        Callback cb = (state,count,values,names) => { if(count>0) result=Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values)); return 0; };
        try { IntPtr error; int code=sqlite3_exec(db, Utf8(sql), cb, IntPtr.Zero, out error); if(code!=0) { if(error!=IntPtr.Zero) sqlite3_free(error); throw new Exception("SQLite SQL failed: "+code); } return result; }
        finally { sqlite3_close(db); }
    }
}
'@
    if ([MsiLabSqlite]::LoadLibrary($LibraryPath) -eq [IntPtr]::Zero) { throw 'Cannot load native SQLite' }
}
function Read-LabContinuity {
    $id = [string](Get-Content "$script:Data\installation.id" -Raw)
    $sequence = [MsiLabSqlite]::Execute("$script:Data\agent.db", "SELECT value FROM kv WHERE key='lastAssignedSequence'")
    $batch = [MsiLabSqlite]::Execute("$script:Data\agent.db", "SELECT hex(body) FROM batch WHERE scan_id='msi-lab-marker'")
    $blob = [IO.File]::ReadAllBytes("$script:Data\msi-lab.dpapi")
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($blob,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
    $key = [Security.Cryptography.CngKey]::Open($script:KeyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
    try { $public = [Convert]::ToBase64String($key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)) } finally { $key.Dispose() }
    [ordered]@{installationId=$id.Trim();sequence=$sequence;bufferMarker=$batch;dpapiCleartext=[Text.Encoding]::UTF8.GetString($plain);publicKey=$public;dpapiHash=(Get-FileHash "$script:Data\msi-lab.dpapi").Hash}
}

function New-LabFailureMsi([string]$Source, [string]$Destination) {
    # A copy only: inject an immediate error after the old product is removed, before commit.
    # The distributable MSI and production source never contain this failure action.
    Copy-Item -LiteralPath $Source -Destination $Destination
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($Destination,1)
    try {
        $view = $database.OpenView("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallFinalize'")
        $view.Execute(); $final = $view.Fetch().IntegerData(1); $view.Close()
        $view = $database.OpenView("SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveExistingProducts'")
        $view.Execute(); $remove = $view.Fetch().IntegerData(1); $view.Close()
        if ($remove -ge ($final-1)) { throw 'No safe post-removal failure sequence' }
        $view=$database.OpenView("SELECT ``Action`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallExecute'")
        $view.Execute(); $execute=$view.Fetch(); $view.Close()
        if (-not $execute) {
            $view=$database.OpenView("INSERT INTO ``InstallExecuteSequence`` (``Action``,``Condition``,``Sequence``) VALUES ('InstallExecute','NOT Installed',6500)")
            $view.Execute(); $view.Close()
        }
        foreach ($sql in @(
            "INSERT INTO ``CustomAction`` (``Action``,``Type``,``Target``) VALUES ('LabDeliberateFailure',19,'Deliberate isolated lab rollback test')",
            ("INSERT INTO ``InstallExecuteSequence`` (``Action``,``Condition``,``Sequence``) VALUES ('LabDeliberateFailure','NOT Installed',"+($final-1)+")"))) {
            $view=$database.OpenView($sql); $view.Execute(); $view.Close()
        }
        $database.Commit()
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
}

# A separate process releases every Windows Installer COM handle before msiexec opens the copy.
if ($FailureSource) { New-LabFailureMsi $FailureSource $FailureDestination }
