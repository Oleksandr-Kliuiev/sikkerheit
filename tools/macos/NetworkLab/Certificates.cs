using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sikkerheit.MacNetworkLab;

internal sealed class Certificates : IDisposable
{
    private readonly RSA _caKey = RSA.Create(2048);
    private readonly List<X509Certificate2> _owned = [];
    internal X509Certificate2 Root { get; }
    internal X509Certificate2 Valid { get; }
    internal X509Certificate2 WrongHost { get; }
    internal X509Certificate2 Expired { get; }
    internal X509Certificate2 Future { get; }

    internal Certificates()
    {
        var now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest("CN=Sikkerheit isolated network lab", _caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        Root = ca.CreateSelfSigned(now.AddDays(-10), now.AddDays(10));
        Valid = Leaf("localhost", now.AddHours(-1), now.AddDays(1));
        WrongHost = Leaf("wrong-host.invalid", now.AddHours(-1), now.AddDays(1));
        Expired = Leaf("localhost", now.AddDays(-3), now.AddDays(-1));
        Future = Leaf("localhost", now.AddDays(1), now.AddDays(2));
    }

    private X509Certificate2 Leaf(string name, DateTimeOffset start, DateTimeOffset end)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(name);
        if (name == "localhost") san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var publicCertificate = request.Create(Root, start, end, RandomNumberGenerator.GetBytes(16));
        var certificate = publicCertificate.CopyWithPrivateKey(key);
        _owned.Add(certificate);
        return certificate;
    }

    public void Dispose()
    {
        foreach (var certificate in _owned) certificate.Dispose();
        Root.Dispose();
        _caKey.Dispose();
    }
}
