using System.Runtime.Versioning;
using System.Security.Cryptography;
using Sikkerheit.Agent.Keys;
using static Sikkerheit.Agent.MacOS.KeychainNative;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Enrollment token encrypted with AES-GCM; its random key is in Keychain, never beside the ciphertext.</summary>
[SupportedOSPlatform("macos")]
public sealed class KeychainSecretProtector(string service = "no.vardahei.sikkerheit.agent.enrollment", bool systemKeychain = false) : ISecretProtector
{
    public byte[] Protect(byte[] secret)
    {
        var key = ReadKey() ?? CreateKey();
        try
        {
            var output = new byte[1 + 12 + 16 + secret.Length];
            output[0] = 1;
            RandomNumberGenerator.Fill(output.AsSpan(1, 12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(output.AsSpan(1, 12), secret, output.AsSpan(29), output.AsSpan(13, 16), "sikkerheit-macos-enrollment-v1"u8);
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] Unprotect(byte[] protectedSecret)
    {
        if (protectedSecret.Length < 29 || protectedSecret[0] != 1) throw new CryptographicException("Invalid enrollment ciphertext");
        var key = ReadKey() ?? throw new CryptographicException("Enrollment Keychain item unavailable");
        try
        {
            var clear = new byte[protectedSecret.Length - 29];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(protectedSecret.AsSpan(1, 12), protectedSecret.AsSpan(29), protectedSecret.AsSpan(13, 16), clear,
                "sikkerheit-macos-enrollment-v1"u8);
            return clear;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public void DeleteSecrets()
    {
        using var scope = new Scope();
        var status = SecItemDelete(Query(scope));
        if (status != -25300) Check(status);
    }

    private nint Query(Scope scope)
    {
        var query = scope.Dictionary(("kSecClass", Symbol("kSecClassGenericPassword")),
        ("kSecAttrService", scope.Text(service)), ("kSecAttrAccount", scope.Text("enrollment-storage")));
        if (systemKeychain) scope.SystemKeychain(query, creation: false);
        return query;
    }

    private byte[]? ReadKey()
    {
        using var scope = new Scope();
        var query = scope.Dictionary(("kSecClass", Symbol("kSecClassGenericPassword")),
            ("kSecAttrService", scope.Text(service)), ("kSecAttrAccount", scope.Text("enrollment-storage")),
            ("kSecReturnData", Symbol("kCFBooleanTrue")), ("kSecMatchLimit", Symbol("kSecMatchLimitOne")));
        if (systemKeychain) scope.SystemKeychain(query, creation: false);
        var status = SecItemCopyMatching(query, out var data);
        if (status == -25300) return null;
        Check(status);
        var result = Bytes(scope.Own(data), 32);
        return result.Length == 32 ? result : throw new CryptographicException("Invalid Keychain encryption key");
    }

    private byte[] CreateKey()
    {
        using var scope = new Scope();
        var key = RandomNumberGenerator.GetBytes(32);
        var query = scope.Dictionary(("kSecClass", Symbol("kSecClassGenericPassword")),
            ("kSecAttrService", scope.Text(service)), ("kSecAttrAccount", scope.Text("enrollment-storage")),
            ("kSecValueData", scope.Data(key)));
        if (systemKeychain) scope.SystemKeychain(query, creation: true);
        var status = SecItemAdd(query, out var result);
        if (result != 0) CFRelease(result);
        if (status != 0) { CryptographicOperations.ZeroMemory(key); Check(status); }
        return key;
    }
}
