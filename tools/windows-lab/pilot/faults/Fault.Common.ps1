# Shared helpers for owner-authorized fault scenarios on the lab OPTIPLEX7040 (run as SYSTEM). Never prints bodies or key material.
$script:DataDir = 'C:\ProgramData\Sikkerheit\Agent'
$script:ServiceName = 'Sikkerheit.Agent'

function Initialize-FaultSqlite([string]$OutDir) {
    # Private copy of the SQLite native library: loading the installed one would block MSI upgrades through Restart Manager.
    $dll = Join-Path $OutDir 'e_sqlite3.dll'
    $installed = 'C:\Program Files\Sikkerheit\Agent\e_sqlite3.dll'
    if (-not (Test-Path $dll)) { Copy-Item $installed $dll }
    Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class FaultSqlite {
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr LoadLibrary(string file);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_exec(IntPtr db, byte[] sql, Callback cb, IntPtr state, out IntPtr err);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_busy_timeout(IntPtr db, int ms);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_close(IntPtr db);
    [DllImport("e_sqlite3", CallingConvention=CallingConvention.Cdecl)] static extern void sqlite3_free(IntPtr p);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Callback(IntPtr s, int n, IntPtr values, IntPtr names);
    static byte[] U(string s) { return System.Text.Encoding.UTF8.GetBytes(s + "\0"); }
    // Read-only query; rows joined by newline, columns by tab.
    public static string Query(string file, string sql) {
        IntPtr db; if (sqlite3_open_v2(U(file), out db, 1, IntPtr.Zero) != 0) throw new Exception("SQLite open failed");
        sqlite3_busy_timeout(db, 5000);
        var rows = new List<string>();
        Callback cb = (s, n, v, names) => { var c = new string[n]; for (int i = 0; i < n; i++) { var p = Marshal.ReadIntPtr(v, i * IntPtr.Size); c[i] = p == IntPtr.Zero ? "" : Marshal.PtrToStringAnsi(p); } rows.Add(string.Join("\t", c)); return 0; };
        try { IntPtr err; int code = sqlite3_exec(db, U(sql), cb, IntPtr.Zero, out err); if (code != 0) { if (err != IntPtr.Zero) sqlite3_free(err); throw new Exception("SQLite query failed " + code); } }
        finally { sqlite3_close(db); }
        return string.Join("\n", rows);
    }
}
'@
    [void][FaultSqlite]::LoadLibrary($dll)
}

function Get-Sha256Text([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') })
}

# Identity hash, queue hash (scan_id/sequence/body hash per row) and sequence counters, without exposing any body.
function Get-AgentState {
    $db = Join-Path $script:DataDir 'agent.db'
    $identity = (Get-FileHash (Join-Path $script:DataDir 'installation.id') -Algorithm SHA256).Hash.ToLowerInvariant()
    $queue = [FaultSqlite]::Query($db, 'select scan_id, sequence, length(body), server_errors from batch order by sequence')
    $bodies = foreach ($row in @([FaultSqlite]::Query($db, 'select scan_id, sequence, hex(body) from batch order by sequence') -split "`n" | Where-Object { $_ })) {
        $c = $row -split "`t"; $hex = $c[2]
        $bytes = New-Object byte[] ($hex.Length / 2); for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
        $sha = [Security.Cryptography.SHA256]::Create()
        [ordered]@{ scanId = $c[0]; sequence = [int64]$c[1]; bodySha256 = (-join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })) }
    }
    $kv = [FaultSqlite]::Query($db, "select key, value from kv where key not like '%secret%' and key not like '%key%' order by key")
    $svc = Get-CimInstance Win32_Service -Filter "Name='$script:ServiceName'"
    [ordered]@{
        at = [DateTime]::UtcNow.ToString('o'); servicePid = $svc.ProcessId; serviceState = $svc.State
        identitySha256 = $identity; queueRows = @($queue -split "`n" | Where-Object { $_ }).Count
        queueSha256 = Get-Sha256Text $queue; queueBodies = @($bodies); kv = $kv
    }
}

function Wait-AgentHealthy([int]$Seconds = 120, [int]$NotPid = 0) {
    $until = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $until) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$script:ServiceName'"
        if ($svc.State -eq 'Running' -and $svc.ProcessId -gt 0 -and $svc.ProcessId -ne $NotPid) { Start-Sleep -Seconds 5
            $again = Get-CimInstance Win32_Service -Filter "Name='$script:ServiceName'"
            if ($again.State -eq 'Running' -and $again.ProcessId -eq $svc.ProcessId) { return $true } }
        Start-Sleep -Seconds 2
    }
    $false
}
