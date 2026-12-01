using Microsoft.Win32;
using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Windows;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class StandaloneMaterial
{
    internal static int Preflight(string root)
    {
        var absent = !Providers().Any(p => CngKey.Exists("Sikkerheit.Agent.DeviceKey", p, CngKeyOpenOptions.MachineKey));
        Program.Save(root, "system-preflight", new { passed = absent, defaultKeyAbsent = absent, identity = StandaloneIdentity.Capture(), batchAccounts = AccountRights.BatchAccounts() });
        return absent ? 0 : 1;
    }

    internal static int Seed(string root)
    {
        var p = Program.Profile(root); var origin = p["origin"]!.GetValue<string>().TrimEnd('/');
        if (!File.Exists(Path.Combine(root, "installation-owned.json")) || origin != "https://127.0.0.1:29845")
            throw new InvalidDataException("Owned loopback-only installation required");
        using var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent");
        var image = "\"C:\\Program Files\\Sikkerheit\\Agent\\Sikkerheit.Agent.exe\" \"--Agent:ServerUrl=" + origin + "\" \"--Agent:Proxy=\"";
        if (service?.GetValue("ImagePath") as string != image) throw new InvalidDataException("Installed agent origin/path drift");
        if (Providers().Any(provider => CngKey.Exists("Sikkerheit.Agent.DeviceKey", provider, CngKeyOpenOptions.MachineKey)))
            throw new InvalidDataException("Existing default CNG key refused");
        var file = @"C:\ProgramData\Sikkerheit\Agent\enrollment.key.dpapi";
        if (File.Exists(file)) throw new InvalidDataException("Existing protected material refused");
        Program.Save(root, "material-intent", new { identifier = p["identifier"]!.GetValue<string>(), defaultKeyAbsentBefore = true, protectedFileAbsentBefore = true });
        var store = new CngDeviceKeyStore();
        using var key = store.Create();
        var provider = key.KeyProtection == "tpm" ? "Microsoft Platform Crypto Provider" : "Microsoft Software Key Storage Provider";
        var thumb = key.PublicKey.Thumbprint();
        Program.Save(root, "material-created-key", new { provider, thumbprint = thumb });
        var bytes = Encoding.UTF8.GetBytes("sikk_" + Base64Url.Encode(RandomNumberGenerator.GetBytes(32)));
        try { File.WriteAllBytes(file, new DpapiSecretProtector().Protect(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        Program.Save(root, "material-seeded", new { passed = true, provider, thumbprint = thumb, keyProtection = key.KeyProtection,
            dpapiSha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file))),
            efsEncrypted = (File.GetAttributes(file) & FileAttributes.Encrypted) != 0,
            scope = "Synthetic material via qualified production CNG/DPAPI classes; no backend enrollment" });
        return 0;
    }

    internal static int Cleanup(string root)
    {
        if (!File.Exists(Path.Combine(root, "material-intent.json"))) return 0;
        var store = new CngDeviceKeyStore();
        using (var key = store.Open())
        {
            if (key is not null)
            {
                var expected = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "material-created-key.json")))!["thumbprint"]!.GetValue<string>();
                if (key.PublicKey.Thumbprint() != expected) throw new InvalidDataException("Foreign device key refused");
            }
        }
        store.Delete();
        var absent = !Providers().Any(p => CngKey.Exists("Sikkerheit.Agent.DeviceKey", p, CngKeyOpenOptions.MachineKey));
        Program.Save(root, "material-cleanup", new { passed = absent, defaultKeyAbsent = absent }); return absent ? 0 : 1;
    }
    internal static int Postflight(string root)
    {
        var profile = Program.Profile(root);
        var keyAbsent = !Providers().Any(p => CngKey.Exists("Sikkerheit.Agent.DeviceKey", p, CngKeyOpenOptions.MachineKey));
        var accountAbsent = !LabAccount.Exists(profile["testUserName"]!.GetValue<string>());
        var before = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "system-preflight.json")))!["batchAccounts"]!.AsArray().Select(x => x!.GetValue<string>()).ToArray();
        var rightsRestored = before.SequenceEqual(AccountRights.BatchAccounts(), StringComparer.Ordinal);
        var profilesAbsent = true;
        var owned = Path.Combine(root, "account-owned.json");
        if (File.Exists(owned))
        {
            var sid = JsonNode.Parse(File.ReadAllText(owned))!["sid"]!.GetValue<string>();
            using var query = new System.Management.ManagementObjectSearcher("SELECT SID FROM Win32_UserProfile WHERE SID='" + sid + "'");
            using var results = query.Get(); profilesAbsent = results.Count == 0;
        }
        using var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sikkerheit.Agent");
        var passed = keyAbsent && accountAbsent && profilesAbsent && rightsRestored && service is null
            && !Directory.Exists(profile["publicRoot"]!.GetValue<string>()) && !Directory.Exists(@"C:\ProgramData\Sikkerheit\Agent")
            && !Directory.Exists(@"C:\Program Files\Sikkerheit\Agent");
        Program.Save(root, "independent-postflight", new { passed, sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value,
            defaultKeyAbsent = keyAbsent, accountAbsent, profileAbsent = profilesAbsent, batchRightsRestored = rightsRestored,
            serviceAbsent = service is null, publicRootAbsent = !Directory.Exists(profile["publicRoot"]!.GetValue<string>()) });
        return passed ? 0 : 1;
    }
    private static CngProvider[] Providers() => [new("Microsoft Platform Crypto Provider"), CngProvider.MicrosoftSoftwareKeyStorageProvider];
}
