using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// Inspects ONLY one standard agent.db via Restart Manager. Never calls shutdown/restart APIs.
if (args is ["--self-test"])
{
    Matcher.SelfTest();
    Console.WriteLine("{\"passed\":true,\"unitCases\":8,\"nativeWindowsExecuted\":false}");
    return 0;
}
var result = new BindingResult(false, "not_started", false, 0, 0);
try
{
    if (args.Length != 0 || !OperatingSystem.IsWindows()) throw new ArgumentException();
    var input = new char[8193]; var length = 0;
    while (length < input.Length)
    {
        var count = Console.In.Read(input, length, input.Length - length);
        if (count == 0) break;
        length += count;
    }
    if (length > 8192) throw new ArgumentException();
    using var doc = JsonDocument.Parse(new string(input, 0, length));
    var root = doc.RootElement;
    var keys = root.EnumerateObject().Select(p => p.Name).ToArray();
    if (keys.Length != 4 || keys.Distinct(StringComparer.Ordinal).Count() != 4 ||
        keys.Except(["databasePath", "processId", "processStartedAt", "agentSha256"], StringComparer.Ordinal).Any()) throw new ArgumentException();
    var path = root.GetProperty("databasePath").GetString()!;
    var pid = root.GetProperty("processId").GetInt32();
    var start = DateTimeOffset.Parse(root.GetProperty("processStartedAt").GetString()!, CultureInfo.InvariantCulture).UtcDateTime;
    var sha = root.GetProperty("agentSha256").GetString();
    var expectedPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sikkerheit", "Agent", "agent.db");
    var expectedExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sikkerheit", "Agent", "Sikkerheit.Agent.exe");
    var assembly = Path.Combine(Path.GetDirectoryName(expectedExe)!, "Sikkerheit.Agent.dll");
    if (pid <= 0 || !string.Equals(Path.GetFullPath(path), expectedPath, StringComparison.OrdinalIgnoreCase) ||
        !File.Exists(path) || sha != "4139cf44729a394067723fd7fd19dfcf713acff6662982efdb6100cfa2a2ac17") throw new ArgumentException();
    for (FileSystemInfo? item = new FileInfo(path); item is not null; item = item is DirectoryInfo d ? d.Parent : ((FileInfo)item).Directory)
        if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new ArgumentException();
    using (var stream = File.OpenRead(assembly))
        if (Convert.ToHexStringLower(SHA256.HashData(stream)) != sha) throw new ArgumentException();
    using var process = Process.GetProcessById(pid);
    if (process.StartTime.ToUniversalTime() != start || !string.Equals(process.MainModule?.FileName, expectedExe, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException();
    result = RestartManager.Inspect(path, (uint)pid, start.ToFileTimeUtc());
    process.Refresh();
    if (process.HasExited || process.StartTime.ToUniversalTime() != start) result = result with { Matched = false, Reason = "process_changed" };
}
catch { result = new(false, "binding_unknown", false, 0, 0); }
Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
return result.Matched && result.SessionEnded ? 0 : 3;

internal sealed record BindingResult(bool Matched, string Reason, bool SessionEnded, int Attempts, uint RegisteredFiles);

[StructLayout(LayoutKind.Sequential)]
internal struct RmFileTime
{
    public uint Low; public uint High;
    public readonly long Value => unchecked((long)(((ulong)High << 32) | Low));
    public static RmFileTime From(long value) => new() { Low = (uint)value, High = (uint)((ulong)value >> 32) };
}
[StructLayout(LayoutKind.Sequential)]
internal struct RmUniqueProcess { public uint Pid; public RmFileTime Started; }
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
internal struct RmProcessInfo
{
    public RmUniqueProcess Process;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string AppName;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string ServiceName;
    public uint ApplicationType; public uint Status; public uint SessionId;
    [MarshalAs(UnmanagedType.Bool)] public bool Restartable;
}

internal static class Matcher
{
    // Returned application names and unrelated PIDs are never serialized or inspected further.
    public static bool Matches(RmProcessInfo row, uint pid, long started) =>
        row.Process.Pid == pid && row.Process.Started.Value == started && row.ApplicationType == 3 &&
        string.Equals(row.ServiceName, "Sikkerheit.Agent", StringComparison.OrdinalIgnoreCase);
    public static void SelfTest()
    {
        const long time = 134_000_000_000_000_001;
        var row = new RmProcessInfo { Process = new() { Pid = 123, Started = RmFileTime.From(time) }, ApplicationType = 3, ServiceName = "Sikkerheit.Agent", AppName = "never exported" };
        static void Require(bool condition) { if (!condition) throw new InvalidOperationException("Matcher regression"); }
        Require(Matches(row, 123, time)); Require(!Matches(row, 124, time)); Require(!Matches(row, 123, time + 1));
        var other = row; other.ServiceName = "other"; Require(!Matches(other, 123, time));
        other = row; other.ApplicationType = 0; Require(!Matches(other, 123, time));
        Require(Marshal.SizeOf<RmUniqueProcess>() == 12); Require(Marshal.SizeOf<RmProcessInfo>() == 668);
        Require(RmFileTime.From(time).Value == time);
    }
}

internal static class RestartManager
{
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RmStartSession(out uint handle, uint flags, StringBuilder sessionKey);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RmRegisterResources(uint handle, uint files, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] names,
        uint applications, IntPtr processes, uint services, IntPtr serviceNames);
    [DllImport("rstrtmgr.dll", ExactSpelling = true)]
    private static extern uint RmGetList(uint handle, out uint needed, ref uint count, [In, Out] RmProcessInfo[]? rows, ref uint reasons);
    [DllImport("rstrtmgr.dll", ExactSpelling = true)] private static extern uint RmEndSession(uint handle);

    public static BindingResult Inspect(string path, uint pid, long start)
    {
        uint session = 0; var opened = false; var ended = false;
        var result = new BindingResult(false, "binding_unknown", false, 0, 0);
        try
        {
            if (RmStartSession(out session, 0, new StringBuilder(33)) != 0) return result;
            opened = true;
            var registered = RmRegisterResources(session, 1, [path], 0, IntPtr.Zero, 0, IntPtr.Zero) == 0;
            if (registered) result = result with { RegisteredFiles = 1 };
            for (var attempt = 1; registered && attempt <= 10; attempt++)
            {
                result = result with { Attempts = attempt };
                uint count = 0, reasons = 0;
                var code = RmGetList(session, out var needed, ref count, null, ref reasons);
                if (needed > 256 || (code != 0 && code != 234)) break;
                if (needed > 0)
                {
                    var rows = new RmProcessInfo[needed]; count = needed;
                    code = RmGetList(session, out needed, ref count, rows, ref reasons);
                    if (needed > 256 || count > rows.Length) break;
                    if (code == 0 && rows.Take((int)count).Any(row => Matcher.Matches(row, pid, start)))
                    {
                        result = result with { Matched = true, Reason = "exact_file_service_pid_start_matched" }; break;
                    }
                    if (code != 0 && code != 234) break;
                }
                if (attempt < 10) Thread.Sleep(100);
            }
        }
        finally { if (opened) ended = RmEndSession(session) == 0; }
        return result with { SessionEnded = ended, Matched = result.Matched && ended, Reason = ended ? result.Reason : "session_cleanup_unknown" };
    }
}
