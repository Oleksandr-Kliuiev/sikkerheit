using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class UserAccess
{
    internal static int Run(string config)
    {
        var value = JsonNode.Parse(File.ReadAllText(config))!;
        var id = value["identifier"]!.GetValue<string>();
        var identity = WindowsIdentity.GetCurrent();
        var admin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        GetTokenInformation(identity.AccessToken.DangerousGetHandle(), 25, IntPtr.Zero, 0, out var size);
        var buffer = Marshal.AllocHGlobal(size);
        string integrity;
        try
        {
            if (!GetTokenInformation(identity.AccessToken.DangerousGetHandle(), 25, buffer, size, out _)) throw new Win32Exception();
            integrity = new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
        }
        finally { Marshal.FreeHGlobal(buffer); }
        if (identity.IsSystem || admin || integrity != "S-1-16-8192" || identity.User!.Value != value["operatorSid"]!.GetValue<string>() || !Guid.TryParseExact(id, "N", out _))
            throw new InvalidDataException("A real non-SYSTEM non-administrator user token is required");
        if (value["tokenControlOnly"]?.GetValue<bool>() == true)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { passed = true, sid = identity.User.Value, administrator = admin,
                system = identity.IsSystem, integritySid = integrity, publicFixtureReadable = true }));
            return 0;
        }
        var checks = new List<object>();
        Denied("read_agent_database", () => File.OpenRead(@"C:\ProgramData\Sikkerheit\Agent\agent.db").Dispose());
        Denied("read_protected_enrollment", () => File.OpenRead(@"C:\ProgramData\Sikkerheit\Agent\enrollment.key.dpapi").Dispose());
        Denied("open_installed_executable_for_write", () => File.Open(@"C:\Program Files\Sikkerheit\Agent\Sikkerheit.Agent.exe", FileMode.Open, FileAccess.Write, FileShare.ReadWrite).Dispose());
        Denied("create_agent_configuration", () =>
        {
            var path = @"C:\Program Files\Sikkerheit\Agent\.sikkerheit-denied-" + id;
            using (File.Open(path, FileMode.CreateNew, FileAccess.Write)) { }
            File.Delete(path); // Unexpected success is a failure; never overwrite a real configuration.
        });
        Denied("registry_configuration_write_access", () =>
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Sikkerheit\Agent", writable: true)
                ?? throw new InvalidDataException("Installed registry prerequisite missing");
        });
        foreach (var (name, access) in new[] { ("service_stop_right", 0x20u), ("service_change_configuration_right", 0x2u) })
        {
            var manager = OpenSCManager(null, null, 1);
            if (manager == IntPtr.Zero) throw new Win32Exception();
            try
            {
                var service = OpenService(manager, "Sikkerheit.Agent", access);
                var error = Marshal.GetLastWin32Error();
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                checks.Add(new { name, passed = service == IntPtr.Zero && error == 5, win32 = error });
            }
            finally { CloseServiceHandle(manager); }
        }
        var keyDenied = false; var cryptoCode = 0;
        var provider = value["keyProvider"]!.GetValue<string>();
        if (provider is not ("Microsoft Software Key Storage Provider" or "Microsoft Platform Crypto Provider"))
            throw new InvalidDataException("The actual SYSTEM-proven device key provider is required");
        try
        {
            using var key = CngKey.Open("Sikkerheit.Agent.DeviceKey", new CngProvider(provider), CngKeyOpenOptions.MachineKey);
            using var signer = new ECDsaCng(key);
            signer.SignData([1, 2, 3], HashAlgorithmName.SHA256);
        }
        catch (CryptographicException e) { cryptoCode = e.HResult; keyDenied = e.HResult is unchecked((int)0x80090010) or unchecked((int)0x80090016) or unchecked((int)0x80070005); }
        checks.Add(new { name = "machine_cng_key_not_usable", passed = keyDenied, hresult = cryptoCode });
        var passed = checks.All(c => JsonSerializer.SerializeToElement(c).GetProperty("passed").GetBoolean());
        Console.WriteLine(JsonSerializer.Serialize(new { passed, identifier = id, sid = identity.User.Value,
            administrator = admin, system = identity.IsSystem, integritySid = integrity, keyProvider = provider, publicFixtureReadable = true, checks }));
        return passed ? 0 : 1;

        void Denied(string name, Action operation)
        {
            var denied = false;
            try { operation(); }
            catch (UnauthorizedAccessException) { denied = true; }
            catch (System.Security.SecurityException) { denied = true; }
            checks.Add(new { name, passed = denied });
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string service, uint access);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr information, int bytes, out int needed);
}
