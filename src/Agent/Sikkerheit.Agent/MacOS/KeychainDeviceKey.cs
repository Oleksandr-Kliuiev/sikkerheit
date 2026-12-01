using System.Formats.Asn1;
using System.Runtime.Versioning;
using Sikkerheit.Agent.Keys;
using Sikkerheit.Agent.Protocol;
using static Sikkerheit.Agent.MacOS.KeychainNative;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Persistent P-256 Keychain key, non-extractable. Software, never advertised as TPM/Secure Enclave.</summary>
[SupportedOSPlatform("macos")]
public sealed class KeychainDeviceKeyStore(string tag = "no.vardahei.sikkerheit.agent.device", bool systemKeychain = false) : IDeviceKeyStore
{
    public IDeviceKey? Open()
    {
        using var scope = new Scope();
        var query = scope.Dictionary(("kSecClass", Symbol("kSecClassKey")),
            ("kSecAttrApplicationTag", scope.Data(System.Text.Encoding.UTF8.GetBytes(tag))),
            ("kSecAttrKeyClass", Symbol("kSecAttrKeyClassPrivate")), ("kSecReturnRef", Symbol("kCFBooleanTrue")),
            ("kSecMatchLimit", Symbol("kSecMatchLimitOne")));
        if (systemKeychain) scope.SystemKeychain(query, creation: false);
        var status = SecItemCopyMatching(query, out var key);
        if (status == -25300) return null;
        Check(status);
        return new KeychainDeviceKey(key);
    }

    public IDeviceKey Create()
    {
        // No automatic replacement: a create/open race must never destroy the identity already stored.
        using var existing = Open();
        if (existing is not null) throw new InvalidOperationException("Device key already exists");
        using var scope = new Scope();
        var attributes = scope.Dictionary(("kSecAttrIsPermanent", Symbol("kCFBooleanTrue")),
            ("kSecAttrIsExtractable", Symbol("kCFBooleanFalse")),
            ("kSecAttrApplicationTag", scope.Data(System.Text.Encoding.UTF8.GetBytes(tag))),
            ("kSecAttrLabel", scope.Text(tag)));
        var request = scope.Dictionary(("kSecAttrKeyType", Symbol("kSecAttrKeyTypeECSECPrimeRandom")),
            ("kSecAttrKeySizeInBits", scope.Number(256)), ("kSecAttrIsExtractable", Symbol("kCFBooleanFalse")), ("kSecPrivateKeyAttrs", attributes));
        if (systemKeychain) scope.SystemKeychain(request, creation: true);
        var key = SecKeyCreateRandomKey(request, out var error);
        // Reopen the persisted identity and verify its attributes before signing.
        CFRelease(OrThrow(key, error));
        return Open() ?? throw new InvalidOperationException("Persistent device key unavailable after generation");
    }

    public void Delete()
    {
        using var scope = new Scope();
        var query = scope.Dictionary(("kSecClass", Symbol("kSecClassKey")),
            ("kSecAttrApplicationTag", scope.Data(System.Text.Encoding.UTF8.GetBytes(tag))),
            ("kSecAttrKeyClass", Symbol("kSecAttrKeyClassPrivate")));
        if (systemKeychain) scope.SystemKeychain(query, creation: false);
        var status = SecItemDelete(query);
        if (status != -25300) Check(status);
    }
}

[SupportedOSPlatform("macos")]
internal sealed class KeychainDeviceKey(nint handle) : IDeviceKey
{
    private nint _handle = handle;
    internal bool IsNonExtractable
    {
        get
        {
            ObjectDisposedException.ThrowIf(_handle == 0, this);
            using var scope = new Scope();
            var attributes = scope.Own(SecKeyCopyAttributes(_handle));
            return CFDictionaryGetValue(attributes, Symbol("kSecAttrIsExtractable")) == Symbol("kCFBooleanFalse");
        }
    }
    public string KeyProtection => KeyProtections.Software;

    public PublicKeyJwk PublicKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_handle == 0, this);
            using var scope = new Scope();
            var key = scope.Own(SecKeyCopyPublicKey(_handle));
            var data = SecKeyCopyExternalRepresentation(key, out var error);
            var bytes = Bytes(scope.Own(OrThrow(data, error)), 256);
            if (bytes.Length != 65 || bytes[0] != 4) throw new InvalidDataException("Expected P-256 public point");
            return new PublicKeyJwk(Base64Url.Encode(bytes[1..33]), Base64Url.Encode(bytes[33..65]));
        }
    }

    public byte[] Sign(byte[] data)
    {
        if (!IsNonExtractable) throw new InvalidOperationException("Device key must be non-extractable");
        ObjectDisposedException.ThrowIf(_handle == 0, this);
        using var scope = new Scope();
        var signature = SecKeyCreateSignature(_handle, Symbol("kSecKeyAlgorithmECDSASignatureMessageX962SHA256"), scope.Data(data), out var error);
        return P1363(Bytes(scope.Own(OrThrow(signature, error)), 256));
    }

    internal static byte[] P1363(byte[] der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        var output = new byte[64];
        for (var i = 0; i < 2; i++)
        {
            var scalar = sequence.ReadIntegerBytes().Span;
            if (scalar.Length == 0 || (scalar[0] & 128) != 0) throw new InvalidDataException("Invalid ECDSA scalar");
            if (scalar.Length > 1 && scalar[0] == 0) scalar = scalar[1..];
            if (scalar.Length > 32) throw new InvalidDataException("Invalid ECDSA scalar length");
            scalar.CopyTo(output.AsSpan((i + 1) * 32 - scalar.Length));
        }
        sequence.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        return output;
    }

    public void Dispose()
    {
        if (_handle != 0) CFRelease(_handle);
        _handle = 0;
    }
}
