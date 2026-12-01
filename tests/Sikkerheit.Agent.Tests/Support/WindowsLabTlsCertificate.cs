using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sikkerheit.Agent.Tests;

/// <summary>Schannel needs a temporary provider-backed TLS key. No certificate store or persisted key-set entry.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsLabTlsCertificate : IDisposable
{
    internal X509Certificate2 Certificate { get; }
    private readonly string _keyFile;
    private bool _disposed;
    internal bool KeyFileDeleted => _disposed && !File.Exists(_keyFile);

    internal WindowsLabTlsCertificate(X509Certificate2 source)
    {
        var password = Guid.NewGuid().ToString("N");
        var pfx = source.Export(X509ContentType.Pfx, password);
        try
        {
            // No PersistKeySet flag: disposing this certificate must delete its own generated provider container.
            Certificate = X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.MachineKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
        try
        {
            using var rsa = Certificate.GetRSAPrivateKey();
            var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            _keyFile = rsa switch
            {
                RSACng native => Path.Combine(data, "Microsoft", "Crypto", "Keys",
                    native.Key.UniqueName ?? throw new CryptographicException("Temporary TLS key name unavailable")),
                RSACryptoServiceProvider legacy => Path.Combine(data, "Microsoft", "Crypto", "RSA", "MachineKeys",
                    legacy.CspKeyContainerInfo.UniqueKeyContainerName),
                _ => throw new CryptographicException("Unrecognized temporary TLS provider"),
            };
            if (!File.Exists(_keyFile)) throw new CryptographicException("Temporary TLS key cleanup path could not be verified");
        }
        catch { Certificate.Dispose(); throw; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        Certificate.Dispose();
        _disposed = true;
    }
}
