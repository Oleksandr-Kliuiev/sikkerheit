using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Npgsql;

namespace Sikkerheit.Host.Platform;

/// <summary>Creates new local material only. Never contacts Entra/Azure or replaces an existing installation.</summary>
public static class VpsInitCommand
{
    public static int Run(string[] args)
    {
        if (args.Length != 2 || !Path.IsPathFullyQualified(args[1]) || Directory.Exists(args[1]) || File.Exists(args[1]))
            throw new InvalidOperationException("Usage: vps-init <new absolute private directory>; existing paths are refused");
        var root = args[1];
        for (var parent = Directory.GetParent(root); parent is not null; parent = parent.Parent)
        {
            if ((Directory.Exists(Path.Combine(parent.FullName, ".git")) || File.Exists(Path.Combine(parent.FullName, ".git")))
                && !Path.GetRelativePath(parent.FullName, root).StartsWith(".dev" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                throw new InvalidOperationException("Private installation material must live outside the source checkout (.dev is laboratory-only)");
        }
        foreach (var name in new[] { "", "config", "runtime-secrets", "maintenance-secrets", "db-secrets", "certificates",
                     "files", "dataprotection", "backups", "backup-credentials", "restore-credentials", "offline-material" })
        {
            var path = Path.Combine(root, name);
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
            else Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        foreach (var name in new[] { "portal", "graph", "dataprotection" })
        {
            using var rsa = RSA.Create(3072);
            using var certificate = NewCertificate(name, rsa, ca: false);
            var password = Password();
            Write(root, "certificates/" + name + ".pfx", certificate.ExportPkcs12(
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 200_000), password));
            Write(root, "certificates/" + name + ".password", password);
            Write(root, "config/" + name + ".cer", certificate.Export(X509ContentType.Cert));
        }
        using var caKey = RSA.Create(3072);
        using var caCertificate = NewCertificate("Sikkerheit database CA", caKey, ca: true);
        var caPassword = Password();
        Write(root, "offline-material/db-ca.pfx", caCertificate.ExportPkcs12(
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 200_000), caPassword));
        Write(root, "offline-material/db-ca.password", caPassword);
        Write(root, "certificates/postgres-ca.crt", caCertificate.ExportCertificatePem());
        Write(root, "db-secrets/ca.crt", caCertificate.ExportCertificatePem());
        using var serverKey = RSA.Create(3072);
        var serverRequest = Request("db", serverKey, ca: false);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("db");
        serverRequest.CertificateExtensions.Add(san.Build());
        using var issued = serverRequest.Create(caCertificate, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(364), RandomNumberGenerator.GetBytes(16));
        Write(root, "db-secrets/server.crt", issued.ExportCertificatePem());
        Write(root, "db-secrets/server.key", serverKey.ExportPkcs8PrivateKeyPem());
        var appPassword = Password();
        var ownerPassword = Password();
        Write(root, "db-secrets/admin-password", Password());
        Write(root, "db-secrets/app-password", appPassword);
        Write(root, "db-secrets/owner-password", ownerPassword);
        foreach (var role in new[] { "app", "owner" })
        {
            var connection = new NpgsqlConnectionStringBuilder
            {
                Host = "db", Database = "sikkerheit", Username = "sikkerheit_" + role,
                Password = role == "app" ? appPassword : ownerPassword,
                SslMode = SslMode.VerifyFull, RootCertificate = "/run/sikkerheit-certs/postgres-ca.crt", MaxPoolSize = 40,
                GssEncryptionMode = GssEncryptionMode.Disable,
            };
            Write(root, (role == "app" ? "runtime-secrets/ConnectionStrings__Sikkerheit" : "maintenance-secrets/owner-connection"), connection.ConnectionString);
        }
        Write(root, "runtime-secrets/Cursors__Key", Password());
        Write(root, "runtime-secrets/Agents__NonceKey", Password());
        // Operator-supplied S3 credentials stay empty until an independently controlled WORM bucket is available.
        foreach (var name in new[] { "AccessKey", "SecretKey" })
        {
            Write(root, "runtime-secrets/SecurityLog__S3__" + name, "");
            Write(root, "restore-credentials/Restore__S3__" + name, "");
        }
        Write(root, "backup-credentials/password", Password());
        var settings = new Dictionary<string, object?>
        {
            ["Hosting"] = new { Profile = "Vps", AllowSoftwareKeys = false, KnownProxies = new[] { "172.30.42.1" }, PortalHosts = new[] { "portal.example.invalid" }, AgentHosts = new[] { "disabled.invalid" } },
            ["Secrets"] = new { Directory = "/run/sikkerheit-secrets" },
            ["Auth"] = new { DevelopmentLogin = false, Entra = new { TenantId = "", ClientId = "", RedirectUri = "https://portal.example.invalid/auth/callback",
                Credential = "FileCertificate", CertificateFile = "/run/sikkerheit-certs/portal.pfx", CertificatePasswordFile = "/run/sikkerheit-certs/portal.password" } },
            ["M365"] = new { ClientId = "", CompanyTenantId = "", ConsentRedirectUri = "https://portal.example.invalid/consent-complete",
                CertificateFile = "/run/sikkerheit-certs/graph.pfx", CertificatePasswordFile = "/run/sikkerheit-certs/graph.password", PerUserMfa = true },
            ["DataProtection"] = new { Directory = "/var/lib/sikkerheit/keys", CertificateFile = "/run/sikkerheit-certs/dataprotection.pfx", CertificatePasswordFile = "/run/sikkerheit-certs/dataprotection.password" },
            ["Storage"] = new { LocalDirectory = "/var/lib/sikkerheit/files" },
            ["SecurityLog"] = new { S3 = new { Endpoint = "", Region = "", Bucket = "" } },
            ["Database"] = new { EntraAuth = false, MigrateOnStart = false, AppRole = "sikkerheit_app" },
            ["Jobs"] = new { Enabled = true, CollectionConcurrency = 8, MaintenanceConcurrency = 2 },
        };
        Write(root, "config/appsettings.vps.json", JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("Private VPS material created. Configuration and WORM credentials are incomplete; deployment is not approved or started.");
        return 0;
    }

    private static string Password() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static CertificateRequest Request(string name, RSA key, bool ca)
    {
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign
            : X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        return request;
    }

    private static X509Certificate2 NewCertificate(string name, RSA key, bool ca) =>
        Request(name, key, ca).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));

    private static void Write(string root, string name, string value) => Write(root, name, System.Text.Encoding.UTF8.GetBytes(value));

    private static void Write(string root, string name, byte[] bytes)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var file = new FileStream(Path.Combine(root, name), options);
        file.Write(bytes);
        file.Flush(flushToDisk: true);
    }
}
