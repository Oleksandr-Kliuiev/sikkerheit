using System.ServiceProcess;
using Microsoft.Win32;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class SecurityPostflight
{
    internal static int Run(string root)
    {
        var profile = Program.Profile(root);
        using var device = new CngDeviceKeyStore().Open();
        using var fault = FaultService.KeyStore(root).Open();
        var clsid = Guid.Parse(profile["faultClsid"]!.GetValue<string>()).ToString("B");
        using var registration = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\CLSID\" + clsid);
        var services = ServiceController.GetServices();
        try
        {
            var noServices = services.All(s => s.ServiceName != "Sikkerheit.Agent" && s.ServiceName != "Sikkerheit.NativeComLab." + profile["identifier"]!.GetValue<string>());
            var restored = AuditPolicy.Verify(root);
            var passed = device is null && fault is null && registration is null && noServices && restored
                && !Directory.Exists(@"C:\ProgramData\Sikkerheit\Agent") && !Directory.Exists(@"C:\Program Files\Sikkerheit\Agent");
            Program.Save(root, "independent-postflight", new { passed, sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value,
                defaultKeyAbsent = device is null, faultKeyAbsent = fault is null, clsidAbsent = registration is null,
                servicesAbsent = noServices, auditAndSourcesRestored = restored });
            return passed ? 0 : 1;
        }
        finally { foreach (var service in services) service.Dispose(); }
    }
}
