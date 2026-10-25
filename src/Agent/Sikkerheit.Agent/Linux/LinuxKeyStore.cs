using System.Runtime.Versioning;
using System.Security.Cryptography;
using Sikkerheit.Agent.Keys;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.Agent.Linux;

/// <summary>P-256 software key in an owner-only file. This is exportable by root, not TPM/HSM protection.</summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxDeviceKeyStore(string directory) : IDeviceKeyStore
{
    private readonly string _path = Path.Combine(directory, "device-key.pkcs8");
    public IDeviceKey? Open()
    {
        var bytes = LinuxPrivateFiles.Read(_path, 4096);
        if (bytes is null) return null;
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(bytes, out var consumed);
            if (consumed != bytes.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                throw new CryptographicException("Invalid Linux P-256 key");
            return new DeviceKey(key);
        }
        catch { key.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public IDeviceKey Create()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var bytes = key.ExportPkcs8PrivateKey();
        try { LinuxPrivateFiles.Create(_path, bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        return Open() ?? throw new IOException("New Linux key unavailable");
    }

    public void Delete() => LinuxPrivateFiles.Delete(_path);

    private sealed class DeviceKey(ECDsa key) : IDeviceKey
    {
        public string KeyProtection => KeyProtections.Software;
        public PublicKeyJwk PublicKey => PublicKeyJwk.FromParameters(key.ExportParameters(false));
        public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        public void Dispose() => key.Dispose();
    }
}

/// <summary>AES-GCM authenticates stored enrollment. Root can read both the wrapping key and ciphertext.</summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxSecretProtector(string directory) : ISecretProtector
{
    private readonly string _path = Path.Combine(directory, "enrollment-aes.key");
    private byte[] Key(bool create)
    {
        var key = LinuxPrivateFiles.Read(_path, 32);
        if (key is { Length: 32 }) return key;
        if (key is not null || !create || File.Exists(Path.Combine(directory, "enrollment.key.linux")))
            throw new CryptographicException("Linux enrollment wrapping key unavailable");
        key = RandomNumberGenerator.GetBytes(32);
        try { LinuxPrivateFiles.Create(_path, key); return key; }
        catch { CryptographicOperations.ZeroMemory(key); throw; }
    }

    public byte[] Protect(byte[] secret)
    {
        var key = Key(create: true);
        try
        {
            var output = new byte[29 + secret.Length]; output[0] = 1;
            RandomNumberGenerator.Fill(output.AsSpan(1, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(output.AsSpan(1, 12), secret, output.AsSpan(29), output.AsSpan(13, 16), "sikkerheit-linux-enrollment-v1"u8);
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] Unprotect(byte[] value)
    {
        if (value.Length < 29 || value[0] != 1) throw new CryptographicException("Invalid Linux enrollment ciphertext");
        var key = Key(create: false);
        try
        {
            var clear = new byte[value.Length - 29]; using var aes = new AesGcm(key, 16);
            aes.Decrypt(value.AsSpan(1, 12), value.AsSpan(29), value.AsSpan(13, 16), clear, "sikkerheit-linux-enrollment-v1"u8);
            return clear;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public void DeleteSecrets() => LinuxPrivateFiles.Delete(_path);
}
