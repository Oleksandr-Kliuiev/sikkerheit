using System.Security.Cryptography;
using System.Runtime.Versioning;
using Sikkerheit.Agent.Linux;

namespace Sikkerheit.Agent.Tests;

public sealed class LinuxKeyStoreTests
{
    public static bool IsLinux => OperatingSystem.IsLinux();
    [Fact(SkipUnless = nameof(IsLinux), Skip = "Native Linux Unix permissions and OpenSSL provider")]
    [Invariant("INV-245")]
    [SupportedOSPlatform("linux")]
    public void Native_provider_rejects_broad_permissions_existing_key_and_cipher_tampering()
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var directory = Path.Combine(Path.GetTempPath(), "sikkerheit-linux-keys-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            var store = new LinuxDeviceKeyStore(directory);
            using (var key = store.Create()) Assert.Equal(64, key.Sign([1, 2, 3]).Length);
            Assert.Throws<IOException>(() => store.Create());
            var path = Path.Combine(directory, "device-key.pkcs8");
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
            Assert.Throws<IOException>(() => store.Open());
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var protector = new LinuxSecretProtector(directory); var secret = new byte[] { 1, 2, 3 };
            var ciphertext = protector.Protect(secret);
            Assert.Equal(secret, protector.Unprotect(ciphertext)); ciphertext[^1] ^= 1;
            Assert.Throws<AuthenticationTagMismatchException>(() => protector.Unprotect(ciphertext));
            store.Delete(); protector.DeleteSecrets(); Assert.Null(store.Open());
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
