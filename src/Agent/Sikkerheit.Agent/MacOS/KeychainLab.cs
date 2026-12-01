using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Explicit opt-in only. Unique lab entries, no network or service changes; always cleans owned entries.</summary>
[SupportedOSPlatform("macos")]
internal static class KeychainLab
{
    internal static int Run(string identifier, bool systemKeychain = false)
    {
        if (systemKeychain && !MacDataDirectory.IsRoot) throw new InvalidOperationException("System Keychain test requires root");
        var id = Guid.Parse(identifier).ToString("N");
        var name = "no.vardahei.sikkerheit.lab." + id;
        var store = new KeychainDeviceKeyStore(name + ".device", systemKeychain);
        var protector = new KeychainSecretProtector(name + ".enrollment", systemKeychain);
        using (var existing = store.Open())
            if (existing is not null) throw new InvalidOperationException("Lab key already exists; not replacing it");
        var tests = new List<string>();
        var created = false;
        var stage = "create_key";
        try
        {
            using (var key = store.Create())
            {
                created = true;
                stage = "verify_non_extractable";
                if (key is not KeychainDeviceKey native || !native.IsNonExtractable)
                    throw new CryptographicException("Keychain did not enforce non-extractability");
                tests.Add("non_extractable_attribute_verified");
                stage = "sign";
                var publicKey = key.PublicKey;
                using var verifier = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = Base64Url.Decode(publicKey.X), Y = Base64Url.Decode(publicKey.Y) } });
                var message = "sikkerheit-macos-keychain-lab-v1"u8.ToArray();
                if (!verifier.VerifyData(message, key.Sign(message), HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || key.KeyProtection != "software")
                    throw new CryptographicException("Native key/signature verification failed");
                tests.Add("native_p256_signature");
                stage = "reopen";
                using var reopened = store.Open() ?? throw new CryptographicException("Persistent key unavailable");
                if (reopened.PublicKey != publicKey) throw new CryptographicException("Reopened key changed");
                tests.Add("persistent_key_reopened");
            }
            stage = "aes_roundtrip";
            var secret = RandomNumberGenerator.GetBytes(48);
            var ciphertext = protector.Protect(secret);
            if (ciphertext.AsSpan().IndexOf(secret) >= 0 || !protector.Unprotect(ciphertext).AsSpan().SequenceEqual(secret))
                throw new CryptographicException("Enrollment protection failed");
            tests.Add("keychain_aes_gcm_roundtrip");
            ciphertext[^1] ^= 1;
            var rejected = false;
            try { protector.Unprotect(ciphertext); }
            catch (CryptographicException) { rejected = true; }
            if (!rejected) throw new CryptographicException("Tampered ciphertext accepted");
            CryptographicOperations.ZeroMemory(secret);
            tests.Add("tamper_rejected");
        }
        catch (Exception)
        {
            Console.Error.WriteLine(JsonSerializer.Serialize(new { passed = false, stage, tests }));
            throw;
        }
        finally
        {
            if (created) { store.Delete(); protector.DeleteSecrets(); }
        }
        using var absent = store.Open();
        if (absent is not null) throw new InvalidOperationException("Lab key cleanup failed");
        tests.Add("owned_entries_cleanup");
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, tests, hardwareProtectionClaimed = false,
            networkRequests = 0, installedService = false, systemKeychain }));
        return 0;
    }
}
