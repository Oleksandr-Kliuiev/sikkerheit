using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Security/CoreFoundation interop. Secrets are CFData in-process, never command line arguments.</summary>
[SupportedOSPlatform("macos")]
internal static class KeychainNative
{
    internal const string Security = "/System/Library/Frameworks/Security.framework/Security";
    private const string Foundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private static readonly nint SecurityLibrary = NativeLibrary.Load(Security);
    private static readonly nint FoundationLibrary = NativeLibrary.Load(Foundation);

    internal static nint Symbol(string name) => Marshal.ReadIntPtr(NativeLibrary.GetExport(
        name.StartsWith("kCF", StringComparison.Ordinal) ? FoundationLibrary : SecurityLibrary, name));

    internal static void Check(int status)
    {
        if (status != 0) throw new InvalidOperationException("Keychain operation failed: " + status);
    }

    internal static byte[] Bytes(nint data, int maximum = 65536)
    {
        var size = CFDataGetLength(data);
        if (size < 0 || size > maximum) throw new InvalidDataException("Invalid Keychain data length");
        var bytes = new byte[(int)size];
        Marshal.Copy(CFDataGetBytePtr(data), bytes, 0, bytes.Length);
        return bytes;
    }

    internal sealed class Scope : IDisposable
    {
        private readonly List<nint> _owned = [];
        internal nint Own(nint value)
        {
            if (value == 0) throw new InvalidOperationException("Keychain returned no value");
            _owned.Add(value);
            return value;
        }
        internal nint Text(string value) => Own(CFStringCreateWithCString(0, value, 0x08000100));
        internal nint Data(byte[] value) => Own(CFDataCreate(0, value, value.Length));
        internal nint Number(int value) => Own(CFNumberCreate(0, 9, ref value));
        internal nint Dictionary(params (string Key, nint Value)[] pairs)
        {
            var dict = Own(CFDictionaryCreateMutable(0, 0, 0, 0));
            foreach (var pair in pairs) CFDictionarySetValue(dict, Symbol(pair.Key), pair.Value);
            return dict;
        }
        internal void SystemKeychain(nint dictionary, bool creation)
        {
            Check(SecKeychainOpen("/Library/Keychains/System.keychain", out var reference));
            var keychain = Own(reference);
            var value = creation ? keychain : Own(CFArrayCreate(0, [keychain], 1, 0));
            CFDictionarySetValue(dictionary, Symbol(creation ? "kSecUseKeychain" : "kSecMatchSearchList"), value);
        }
        public void Dispose()
        {
            for (var i = _owned.Count - 1; i >= 0; i--) CFRelease(_owned[i]);
        }
    }

    [DllImport(Security)] private static extern int SecKeychainOpen([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out nint keychain);
    [DllImport(Foundation)] private static extern nint CFArrayCreate(nint allocator, nint[] values, nint count, nint callbacks);
    [DllImport(Security)] internal static extern nint SecKeyCreateRandomKey(nint attributes, out nint error);
    [DllImport(Security)] internal static extern nint SecKeyCopyAttributes(nint key);
    [DllImport(Foundation)] internal static extern nint CFDictionaryGetValue(nint dictionary, nint key);
    [DllImport(Security)] internal static extern nint SecKeyCopyPublicKey(nint key);
    [DllImport(Security)] internal static extern nint SecKeyCopyExternalRepresentation(nint key, out nint error);
    [DllImport(Security)] internal static extern nint SecKeyCreateSignature(nint key, nint algorithm, nint data, out nint error);
    [DllImport(Security)] internal static extern int SecItemCopyMatching(nint query, out nint result);
    [DllImport(Security)] internal static extern int SecItemAdd(nint attributes, out nint result);
    [DllImport(Security)] internal static extern int SecItemDelete(nint query);
    [DllImport(Foundation)] internal static extern void CFRelease(nint value);
    [DllImport(Foundation)] private static extern nint CFStringCreateWithCString(nint allocator, [MarshalAs(UnmanagedType.LPUTF8Str)] string value, uint encoding);
    [DllImport(Foundation)] private static extern nint CFDataCreate(nint allocator, byte[] data, nint length);
    [DllImport(Foundation)] private static extern nint CFDataGetLength(nint data);
    [DllImport(Foundation)] private static extern nint CFDataGetBytePtr(nint data);
    [DllImport(Foundation)] private static extern nint CFNumberCreate(nint allocator, int type, ref int value);
    [DllImport(Foundation)] private static extern nint CFDictionaryCreateMutable(nint allocator, nint capacity, nint keys, nint values);
    [DllImport(Foundation)] private static extern void CFDictionarySetValue(nint dictionary, nint key, nint value);

    internal static nint OrThrow(nint result, nint error)
    {
        if (error != 0) CFRelease(error);
        return result != 0 ? result : throw new InvalidOperationException("Keychain operation unavailable; no software-file fallback");
    }
}
