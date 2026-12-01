using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sikkerheit.Host.Platform;

/// <summary>Mounted secrets are never read from public data directories or printed in diagnostics.</summary>
public static class PrivateMaterial
{
    public static string ReadText(string path)
    {
        CheckFile(path);
        return File.ReadAllText(path).TrimEnd('\r', '\n');
    }

    public static void CheckFile(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !File.Exists(path) || new FileInfo(path).LinkTarget is not null)
            throw new InvalidOperationException("A secret must be an existing absolute regular file");
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(path);
            if ((mode & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute |
                         UnixFileMode.GroupWrite | UnixFileMode.GroupExecute)) != 0)
                throw new InvalidOperationException("Secret file permits access outside its dedicated owner/group");
        }
    }

    public static X509Certificate2 Certificate(string path, string passwordFile, bool allowExpired = false)
    {
        CheckFile(path);
        // AppleCrypto does not support EphemeralKeySet; macOS is a development host, the VPS runtime is Linux.
        var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
        var certificate = X509CertificateLoader.LoadPkcs12FromFile(path, ReadText(passwordFile), flags);
        using var key = certificate.GetRSAPrivateKey();
        if (!certificate.HasPrivateKey || key is null || key.KeySize < 3072 || (!allowExpired &&
            (certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow || certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow)))
        {
            certificate.Dispose();
            throw new InvalidOperationException("An active RSA certificate of at least 3072 bits with a private key is required");
        }
        return certificate;
    }

    public static void LoadConfiguration(ConfigurationManager configuration)
    {
        var directory = configuration["Secrets:Directory"];
        if (string.IsNullOrWhiteSpace(directory)) return;
        if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
            throw new InvalidOperationException("Secrets:Directory must be an existing absolute directory");
        string[] keys = ["ConnectionStrings:Sikkerheit", "ConnectionStrings:SikkerheitOwner", "Cursors:Key", "Agents:NonceKey",
            "SecurityLog:S3:AccessKey", "SecurityLog:S3:SecretKey", "SecurityLog:S3:SessionToken", "SecurityLog:S3:CredentialsExpireAt",
            "Restore:S3:AccessKey", "Restore:S3:SecretKey"];
        var values = new Dictionary<string, string?>();
        foreach (var key in keys)
        {
            var path = Path.Combine(directory, key.Replace(":", "__", StringComparison.Ordinal));
            if (File.Exists(path)) values[key] = ReadText(path);
        }
        configuration.AddInMemoryCollection(values);
        if (configuration["Secrets:OwnerConnectionFile"] is { Length: > 0 } owner)
            configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:SikkerheitOwner"] = ReadText(owner) });
        if (configuration["Secrets:RestoreDirectory"] is { Length: > 0 } restore)
        {
            var extra = new Dictionary<string, string?>();
            foreach (var name in new[] { "AccessKey", "SecretKey" }) extra["Restore:S3:" + name] = ReadText(Path.Combine(restore, "Restore__S3__" + name));
            foreach (var name in new[] { "SessionToken", "CredentialsExpireAt" })
            {
                var path = Path.Combine(restore, "Restore__S3__" + name);
                // The dedicated restore directory is authoritative, including absence of an optional session.
                extra["Restore:S3:" + name] = File.Exists(path) ? ReadText(path) : null;
            }
            configuration.AddInMemoryCollection(extra);
        }
    }
}
