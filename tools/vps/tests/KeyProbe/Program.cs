using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Sikkerheit.Host.Platform;

// Offline preparation probe: never changes production approval flags or contacts external services.
if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Run the preparation probe inside the Linux runtime image");
if (args.Length != 1 || args[0] is not ("protect" or "unprotect"))
    throw new InvalidOperationException("Usage: KeyProbe protect|unprotect; requires dedicated VPS certificate/keyring mounts");
const string certificates = "/run/sikkerheit-certs";
const string keyring = "/var/lib/sikkerheit/keys";
const string sampleFile = "/var/lib/sikkerheit/files/.keyprobe-sample";
const string sample = "Sikkerheit synthetic preparation probe";
foreach (var name in new[] { "portal", "graph", "dataprotection" })
{
    using var certificate = PrivateMaterial.Certificate($"{certificates}/{name}.pfx", $"{certificates}/{name}.password");
    using var key = certificate.GetRSAPrivateKey()!;
    var data = Encoding.UTF8.GetBytes(sample);
    var signature = key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    using var publicKey = certificate.GetRSAPublicKey()!;
    if (!publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
        throw new CryptographicException("Certificate signing roundtrip failed");
    Console.WriteLine(JsonSerializer.Serialize(new { certificate = name, certificate.Thumbprint, bits = key.KeySize, signingVerified = true }));
}
using var encryptionCertificate = PrivateMaterial.Certificate($"{certificates}/dataprotection.pfx", $"{certificates}/dataprotection.password");
var provider = DataProtectionProvider.Create(new DirectoryInfo(keyring), builder =>
    builder.SetApplicationName("Sikkerheit").ProtectKeysWithCertificate(encryptionCertificate));
var protector = provider.CreateProtector("sikkerheit-vps-preparation-probe");
if (args[0] == "protect")
{
    using var file = new FileStream(sampleFile, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
    var encrypted = Encoding.UTF8.GetBytes(protector.Protect(sample));
    file.Write(encrypted);
    file.Flush(flushToDisk: true);
}
else
{
    if (protector.Unprotect(PrivateMaterial.ReadText(sampleFile)) != sample)
        throw new CryptographicException("Persistent Data Protection roundtrip failed");
    File.Delete(sampleFile);
}
Console.WriteLine(JsonSerializer.Serialize(new { mode = args[0], dataProtectionVerified = true }));
