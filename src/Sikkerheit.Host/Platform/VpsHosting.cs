using Microsoft.AspNetCore.DataProtection;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.Host.Platform;

public static class VpsHosting
{
    public static bool Enabled(IConfiguration configuration) => configuration["Hosting:Profile"] == "Vps";

    public static readonly string[] RequiredSettings = ProductionConfiguration.RequiredSettings.Except([
        "M365:KeyVaultUri", "M365:CertificateName", "DataProtection:BlobUri", "DataProtection:KeyVaultKeyId",
        "SecurityLog:ContainerUri", "Storage:BlobServiceUri",
    ]).Concat([
        "M365:CertificateFile", "M365:CertificatePasswordFile", "Auth:Entra:CertificateFile", "Auth:Entra:CertificatePasswordFile",
        "DataProtection:Directory", "DataProtection:CertificateFile", "DataProtection:CertificatePasswordFile", "Storage:LocalDirectory",
        "SecurityLog:S3:Endpoint", "SecurityLog:S3:Bucket", "SecurityLog:S3:Region", "SecurityLog:S3:AccessKey", "SecurityLog:S3:SecretKey", "Secrets:Directory", "Hosting:KnownProxies:0",
    ]).ToArray();

    public static void Validate(IConfiguration configuration)
    {
        if (!configuration.GetValue("Hosting:AllowSoftwareKeys", false))
            throw new InvalidOperationException("VPS software keys require explicit Hosting:AllowSoftwareKeys=true; they are not HSM keys");
        if (configuration.GetValue("Restore:Required", false) && !configuration.GetValue("Maintenance:Enabled", false))
        {
            var gateFile = configuration["Restore:GateFile"] ?? throw new InvalidOperationException("Restore gate file is required");
            using var gate = System.Text.Json.JsonDocument.Parse(PrivateMaterial.ReadText(gateFile));
            if (!gate.RootElement.TryGetProperty("state", out var state) || state.GetString() != "ready")
                throw new InvalidOperationException("Restored VPS must complete journal replay and owner review before serving requests");
        }
        foreach (var key in new[] { "M365:KeyVaultUri", "DataProtection:BlobUri", "DataProtection:KeyVaultKeyId", "SecurityLog:ContainerUri", "Storage:BlobServiceUri" })
            if (!string.IsNullOrEmpty(configuration[key])) throw new InvalidOperationException("VPS cannot mix Azure storage/key settings: " + key);
        foreach (var name in new[] { "ConnectionStrings__Sikkerheit", "Cursors__Key", "Agents__NonceKey", "SecurityLog__S3__AccessKey", "SecurityLog__S3__SecretKey" })
            PrivateMaterial.CheckFile(Path.Combine(configuration["Secrets:Directory"]!, name));
        if (configuration["SecurityLog:S3:SessionToken"] is not null)
            PrivateMaterial.CheckFile(Path.Combine(configuration["Secrets:Directory"]!, "SecurityLog__S3__SessionToken"));
        if (configuration.GetValue("Auth:DevelopmentLogin", false) || configuration.GetValue("Database:EntraAuth", false)
            || configuration.GetValue("Database:MigrateOnStart", false) || configuration["Auth:Entra:Credential"] != "FileCertificate")
            throw new InvalidOperationException("VPS requires FileCertificate, password database auth, no development login and separate migrate command");
        foreach (var key in new[] { "Auth:Entra:TenantId", "Auth:Entra:ClientId", "M365:ClientId", "M365:CompanyTenantId" })
            if (!Guid.TryParse(configuration[key], out var id) || id == Guid.Empty) throw new InvalidOperationException(key + " must be a nonempty UUID");
        foreach (var proxy in configuration.GetSection("Hosting:KnownProxies").Get<string[]>() ?? [])
            if (!System.Net.IPAddress.TryParse(proxy, out _)) throw new InvalidOperationException("KnownProxies must contain explicit IP addresses");
        var hosts = configuration.GetSection("Hosting:PortalHosts").Get<string[]>() ?? [];
        foreach (var (name, path) in new[] { ("Auth:Entra:RedirectUri", "/auth/callback"), ("M365:ConsentRedirectUri", "/consent-complete") })
            if (!Uri.TryCreate(configuration[name], UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.AbsolutePath != path
                || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 || !hosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException(name + " must be the HTTPS callback on the configured portal host");
        foreach (var section in new[] { "M365", "Auth:Entra", "DataProtection" })
        {
            using var certificate = PrivateMaterial.Certificate(configuration[section + ":CertificateFile"]!,
                configuration[section + ":CertificatePasswordFile"]!);
        }
        foreach (var name in new[] { "DataProtection:Directory", "Storage:LocalDirectory" })
        {
            var path = configuration[name]!;
            if (!Path.IsPathFullyQualified(path) || !Directory.Exists(path) || new DirectoryInfo(path).LinkTarget is not null)
                throw new InvalidOperationException(name + " must be an existing absolute non-symlink directory");
            if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite |
                UnixFileMode.OtherExecute | UnixFileMode.GroupWrite)) != 0)
                throw new InvalidOperationException(name + " must be private to the dedicated service user/group");
        }
        (configuration.GetSection("SecurityLog:S3").Get<S3LogOptions>() ?? new()).Validate();
        var files = Path.TrimEndingDirectorySeparator(Path.GetFullPath(configuration["Storage:LocalDirectory"]!)) + Path.DirectorySeparatorChar;
        var keys = Path.TrimEndingDirectorySeparator(Path.GetFullPath(configuration["DataProtection:Directory"]!)) + Path.DirectorySeparatorChar;
        if (files.StartsWith(keys, StringComparison.Ordinal) || keys.StartsWith(files, StringComparison.Ordinal))
            throw new InvalidOperationException("Data Protection keys and downloadable files require separate directory trees");
        var connection = new Npgsql.NpgsqlConnectionStringBuilder(configuration.GetConnectionString("Sikkerheit")!);
        if (connection.Username != "sikkerheit_app" || string.IsNullOrEmpty(connection.Password))
            throw new InvalidOperationException("VPS runtime must use the dedicated sikkerheit_app database role with a password");
        if (connection.SslMode != Npgsql.SslMode.VerifyFull || !Path.IsPathFullyQualified(connection.RootCertificate ?? ""))
            throw new InvalidOperationException("VPS database connections require VerifyFull TLS and an explicit CA file");
        if (configuration.GetConnectionString("SikkerheitOwner") is not null && !configuration.GetValue("Maintenance:Enabled", false))
            throw new InvalidOperationException("Owner database credentials must not be mounted in the web service");
    }

    public static void ConfigureDataProtection(IServiceCollection services, IConfiguration configuration)
    {
        var certificate = PrivateMaterial.Certificate(configuration["DataProtection:CertificateFile"]!, configuration["DataProtection:CertificatePasswordFile"]!);
        services.AddSingleton(certificate);
        var protection = services.AddDataProtection().SetApplicationName("Sikkerheit")
            .PersistKeysToFileSystem(new DirectoryInfo(configuration["DataProtection:Directory"]!)).ProtectKeysWithCertificate(certificate);
        var previous = new List<System.Security.Cryptography.X509Certificates.X509Certificate2> { certificate };
        foreach (var item in configuration.GetSection("DataProtection:PreviousCertificates").GetChildren())
        {
            var old = PrivateMaterial.Certificate(item["CertificateFile"]!, item["CertificatePasswordFile"]!, allowExpired: true);
            // Certificates must stay available for the full lifetime of encrypted caches and retained backups.
            previous.Add(old);
        }
        protection.UnprotectKeysWithAnyCertificate(previous.ToArray());
    }

    public static IGraphTokenProvider GraphTokens(M365Options options, TimeProvider clock) => new AssertionGraphTokenProvider(
        options.ClientId!, new FileClientAssertion(options.ClientId!, options.CertificateFile!, options.CertificatePasswordFile!, clock));
}
