using System.Runtime.InteropServices;
using System.Diagnostics;
using Microsoft.Win32;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class NativeCom
{
    private static Factory? _factory;
    private static string _root = "";

    internal static int Preflight(string root)
    {
        var clsid = Guid.Parse(Program.Profile(root)["faultClsid"]!.GetValue<string>()).ToString("B");
        var registry = @"SOFTWARE\Classes\CLSID\" + clsid;
        using (var existing = Registry.LocalMachine.OpenSubKey(registry))
            if (existing is not null) throw new InvalidDataException("Existing CLSID refused");
        var exe = Environment.ProcessPath!;
        var command = '"' + exe + "\" com-server \"" + root + '"';
        Process? server = null;
        try
        {
            using (var key = Registry.LocalMachine.CreateSubKey(registry + @"\LocalServer32")) key.SetValue("", command);
            var start = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
            start.ArgumentList.Add("com-server"); start.ArgumentList.Add(root);
            server = Process.Start(start) ?? throw new InvalidOperationException("COM server did not start");
            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (!File.Exists(Path.Combine(root, "com-ready.json")) && DateTime.UtcNow < deadline && !server.HasExited) Thread.Sleep(100);
            if (!File.Exists(Path.Combine(root, "com-ready.json"))) throw new TimeoutException("Own COM server readiness");
            start = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true };
            start.ArgumentList.Add("com-smoke"); start.ArgumentList.Add(root);
            using var client = Process.Start(start) ?? throw new InvalidOperationException("COM smoke did not start");
            if (!client.WaitForExit(25000)) { client.Kill(); throw new TimeoutException("COM smoke timeout"); }
            var error = client.StandardError.ReadToEnd();
            File.WriteAllText(Path.Combine(root, "com-smoke-error.private.log"), error);
            if (client.ExitCode != 0) throw new InvalidOperationException("Native COM preflight failed; inspect own diagnostic log");
            Program.Save(root, "com-preflight", new { passed = true, serverPid = server.Id, clientPid = client.Id, runtime = Environment.Version.ToString() });
            return 0;
        }
        finally
        {
            File.WriteAllText(Path.Combine(root, "stop-com.flag"), "owned preflight cleanup");
            if (server is not null) { if (!server.WaitForExit(5000)) server.Kill(); server.Dispose(); }
            using (var key = Registry.LocalMachine.OpenSubKey(registry + @"\LocalServer32"))
                if (key?.GetValue("") as string != command) throw new InvalidDataException("Own CLSID changed; refusing overwrite");
            Registry.LocalMachine.DeleteSubKeyTree(registry);
            File.Delete(Path.Combine(root, "stop-com.flag"));
            File.Delete(Path.Combine(root, "com-ready.json"));
        }
    }

    internal static int Server(string root)
    {
        _root = root;
        var clsid = Guid.Parse(Program.Profile(root)["faultClsid"]!.GetValue<string>());
        Marshal.ThrowExceptionForHR(CoInitializeEx(IntPtr.Zero, 0)); // MTA: independent RPC calls can block concurrently.
        _factory = new Factory(root);
        var pointer = Marshal.GetComInterfaceForObject(_factory, typeof(IClassFactory));
        uint cookie = 0;
        try
        {
            Marshal.ThrowExceptionForHR(CoRegisterClassObject(ref clsid, pointer, 4, 1, out cookie));
            Program.Save(root, "com-ready", new { pid = Environment.ProcessId, clsid, at = DateTimeOffset.UtcNow });
            var deadline = DateTime.UtcNow.AddMinutes(20);
            while (!File.Exists(Path.Combine(root, "stop-com.flag")) && DateTime.UtcNow < deadline) Thread.Sleep(100);
            return 0;
        }
        finally
        {
            if (cookie != 0) CoRevokeClassObject(cookie);
            Marshal.Release(pointer);
            CoUninitialize();
            GC.KeepAlive(_factory);
            GC.KeepAlive(_root);
        }
    }

    internal static object Connect(string root) => Activator.CreateInstance(Type.GetTypeFromCLSID(
        Guid.Parse(Program.Profile(root)["faultClsid"]!.GetValue<string>()), throwOnError: true)!)!;

    internal static int Smoke(string root)
    {
        dynamic value = Connect(root);
        try
        {
            int server = value.ProcessId();
            if (server == Environment.ProcessId || server != System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(root, "com-ready.json")))!["pid"]!.GetValue<int>())
                throw new InvalidDataException("A real different-process COM server is required");
            Program.Save(root, "com-smoke", new { passed = true, clientPid = Environment.ProcessId, serverPid = server });
            return 0;
        }
        finally { Marshal.FinalReleaseComObject(value); }
    }

    [DllImport("ole32.dll")] private static extern int CoInitializeEx(IntPtr reserved, uint flags);
    [DllImport("ole32.dll")] private static extern void CoUninitialize();
    [DllImport("ole32.dll")] private static extern int CoRegisterClassObject(ref Guid clsid, IntPtr factory, uint context, uint flags, out uint cookie);
    [DllImport("ole32.dll")] private static extern int CoRevokeClassObject(uint cookie);
}

[ComVisible(true), Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IClassFactory
{
    [PreserveSig] int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance);
    [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool value);
}

[ComVisible(true), ClassInterface(ClassInterfaceType.None)]
public sealed class Factory(string root) : IClassFactory
{
    public int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance)
    {
        instance = IntPtr.Zero;
        if (outer != IntPtr.Zero) return unchecked((int)0x80040110);
        var pointer = Marshal.GetIUnknownForObject(new HangDispatch(root));
        try { return Marshal.QueryInterface(pointer, in iid, out instance); }
        finally { Marshal.Release(pointer); }
    }
    public int LockServer(bool value) => 0;
}

[ComVisible(true), ClassInterface(ClassInterfaceType.AutoDispatch)]
public sealed class HangDispatch(string root)
{
    public int ProcessId() => Environment.ProcessId;
    public void Block(int slot)
    {
        if (slot is < 1 or > 3) throw new ArgumentOutOfRangeException(nameof(slot));
        Program.Save(root, "com-entered-" + slot, new { slot, serverPid = Environment.ProcessId, at = DateTimeOffset.UtcNow });
        Thread.Sleep(Timeout.Infinite); // Deliberately unresponsive owned server; the client is blocked in native COM/RPC.
    }
}
