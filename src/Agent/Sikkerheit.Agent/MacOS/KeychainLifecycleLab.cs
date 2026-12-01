using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Explicit root laboratory protocol across installer versions. Only GUID-scoped lab entries are touched.</summary>
[SupportedOSPlatform("macos")]
internal static class KeychainLifecycleLab
{
    internal static int Run(string operation, string identifier, string proofPath)
    {
        if (!MacDataDirectory.IsRoot || operation is not ("create" or "verify" or "delete"))
            throw new InvalidOperationException("Invalid System Keychain laboratory operation");
        var name = "no.vardahei.sikkerheit.lab." + Guid.Parse(identifier).ToString("N");
        var store = new KeychainDeviceKeyStore(name + ".device", systemKeychain: true);
        var protector = new KeychainSecretProtector(name + ".enrollment", systemKeychain: true);
        if (operation == "delete")
        {
            store.Delete();
            protector.DeleteSecrets();
        }
        else if (operation == "create")
        {
            using var existing = store.Open();
            if (existing is not null || File.Exists(proofPath)) throw new InvalidOperationException("Existing lab state");
            using var file = new FileStream(proofPath, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
            using var key = store.Create();
            var proof = JsonSerializer.SerializeToUtf8Bytes(new Proof(key.PublicKey, protector.Protect("synthetic-enrollment-not-a-real-token"u8.ToArray())));
            file.Write(proof);
        }
        else
        {
            var proof = JsonSerializer.Deserialize<Proof>(File.ReadAllBytes(proofPath)) ?? throw new InvalidDataException("Missing lab proof");
            using var key = store.Open() ?? throw new CryptographicException("Persistent key unavailable");
            if (key.PublicKey != proof.PublicKey) throw new CryptographicException("Public identity changed");
            using var verifier = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = Base64Url.Decode(proof.PublicKey.X), Y = Base64Url.Decode(proof.PublicKey.Y) } });
            var message = "sikkerheit-macos-keychain-lifecycle"u8.ToArray();
            if (!verifier.VerifyData(message, key.Sign(message), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new CryptographicException("Signature failed");
            var clear = protector.Unprotect(proof.Ciphertext);
            try
            {
                if (!clear.AsSpan().SequenceEqual("synthetic-enrollment-not-a-real-token"u8))
                    throw new CryptographicException("Decryption failed");
            }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        Console.WriteLine(JsonSerializer.Serialize(new { passed = true, operation, systemKeychain = true }));
        return 0;
    }

    private sealed record Proof(PublicKeyJwk PublicKey, byte[] Ciphertext);
}
