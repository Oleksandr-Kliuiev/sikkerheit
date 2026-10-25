using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class RdpSessions
{
    internal sealed record Session(int Id, string Station, int State, string User, string Domain, int Protocol, int LockFlag);
    internal static Session[] Snapshot()
    {
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var buffer, out var count)) throw new Win32Exception();
        try
        {
            var result = new List<Session>();
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<Info>(buffer + i * Marshal.SizeOf<Info>());
                var protocol = Number(s.Id, 16, false); var flag = Number(s.Id, 26, true);
                result.Add(new(s.Id, Marshal.PtrToStringUni(s.Station) ?? "", s.State, Text(s.Id, 5), Text(s.Id, 7), protocol, flag));
            }
            return result.ToArray();
        }
        finally { WTSFreeMemory(buffer); }
    }
    private static string Text(int id, int kind)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, kind, out var p, out _)) return "";
        try { return Marshal.PtrToStringUni(p) ?? ""; } finally { WTSFreeMemory(p); }
    }
    private static int Number(int id, int kind, bool extended)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, kind, out var p, out var bytes)) return -1;
        try
        {
            // WTSINFOEX: DWORD Level, 8-byte-aligned union. LEVEL1 begins with three DWORDs.
            return extended ? bytes >= 20 && Marshal.ReadInt32(p) == 1 ? Marshal.ReadInt32(p, 16) : -1 : bytes >= 2 ? Marshal.ReadInt16(p) : -1;
        }
        finally { WTSFreeMemory(p); }
    }
    internal static int Restore(string root)
    {
        var owned = LabAccount.Owned(root); var name = owned["name"]!.GetValue<string>();
        foreach (var s in Snapshot().Where(s => s.User.Equals(name, StringComparison.OrdinalIgnoreCase)))
        {
            if (s.Id == 0 || s.Domain != Environment.MachineName) throw new InvalidDataException("Foreign session refused");
            if (!WTSLogoffSession(IntPtr.Zero, s.Id, true)) throw new Win32Exception();
        }
        if (Snapshot().Any(s => s.User.Equals(name, StringComparison.OrdinalIgnoreCase))) throw new InvalidDataException("Own RDP session remains");
        var before = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "rdp-sessions-before.json")))!.AsArray();
        var original = before.Single(n => n!["User"]!.GetValue<string>().Equals("Brukar", StringComparison.OrdinalIgnoreCase))!;
        var id = original["Id"]!.GetValue<int>(); var flag = original["LockFlag"]!.GetValue<int>();
        var live = Snapshot().Single(s => s.Id == id && s.User.Equals("Brukar", StringComparison.OrdinalIgnoreCase));
        if (original["State"]!.GetValue<int>() == 0 && (live.State != 0 || live.Protocol != 0))
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "tscon.exe"), id + " /dest:console") { UseShellExecute = false, CreateNoWindow = true })!;
            p.WaitForExit(10000); if (!p.HasExited || p.ExitCode != 0) throw new InvalidDataException("Original console restoration failed");
        }
        // Reapply an originally locked console using its existing interactive token, without credentials.
        if (flag == 0 && Snapshot().Single(s => s.Id == id).LockFlag != 0) LockExistingConsole(root, id);
        var after = Snapshot(); var restored = after.Single(s => s.Id == id && s.User.Equals("Brukar", StringComparison.OrdinalIgnoreCase));
        var passed = restored.State == original["State"]!.GetValue<int>() && restored.Protocol == original["Protocol"]!.GetValue<int>() && restored.LockFlag == flag;
        Program.Save(root, "rdp-console-restored", new { passed, ownSessionAbsent = true, before, after, existingUserLoggedOff = false });
        return passed ? 0 : 1;
    }
    private static void LockExistingConsole(string root, int id)
    {
        var live = Snapshot().Single(s => s.Id == id);
        if (live.User != "Brukar" || live.Domain != Environment.MachineName || live.Protocol != 0 || live.State != 0)
            throw new InvalidDataException("Original console identity required");
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!; scheduler.Connect();
        dynamic folder = scheduler.GetFolder(@"\"); var name = "Sikkerheit-LockConsole-" + Program.Profile(root)["identifier"]!.GetValue<string>();
        var created = false;
        try
        {
            try { var existing = folder.GetTask(name); Marshal.FinalReleaseComObject(existing); throw new InvalidDataException("Existing console task refused"); }
            catch (Exception e) when (e.HResult == unchecked((int)0x80070002)) { }
            dynamic task = scheduler.NewTask(0); task.Principal.UserId = Environment.MachineName + @"\Brukar";
            task.Principal.LogonType = 3; task.Principal.RunLevel = 0; task.Settings.ExecutionTimeLimit = "PT1M";
            dynamic action = task.Actions.Create(0); action.Path = Path.Combine(Environment.SystemDirectory, "rundll32.exe"); action.Arguments = "user32.dll,LockWorkStation";
            dynamic registered = folder.RegisterTaskDefinition(name, task, 2, task.Principal.UserId, null, 3, null); created = true; registered.Run(null);
            for (var n = 0; n < 30 && Snapshot().Single(s => s.Id == id).LockFlag != 0; n++) Thread.Sleep(200);
            if (Snapshot().Single(s => s.Id == id).LockFlag != 0) throw new InvalidDataException("Original console lock restoration failed");
        }
        finally { if (created) folder.DeleteTask(name, 0); Marshal.FinalReleaseComObject(folder); Marshal.FinalReleaseComObject(scheduler); }
    }
    [StructLayout(LayoutKind.Sequential)] private struct Info { public int Id; public IntPtr Station; public int State; }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool WTSQuerySessionInformation(IntPtr server, int id, int kind, out IntPtr info, out int bytes);
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSLogoffSession(IntPtr server, int id, bool wait);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr p);
}
