using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.Platform;

public sealed class VpsMaterial : IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "sikkerheit-vps-tests-" + Guid.NewGuid().ToString("N"));
    public VpsMaterial() => VpsInitCommand.Run(["vps-init", Root]);
    public ConfigurationManager Configuration()
    {
        var configuration = new ConfigurationManager();
        configuration.AddJsonFile(Path.Combine(Root, "config/appsettings.vps.json"));
        configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Hosting:AllowSoftwareKeys"] = "true", ["Secrets:Directory"] = Path.Combine(Root, "runtime-secrets"),
            ["DataProtection:Directory"] = Path.Combine(Root, "dataprotection"), ["Storage:LocalDirectory"] = Path.Combine(Root, "files"),
            ["Auth:Entra:TenantId"] = "11111111-1111-4111-8111-111111111111", ["Auth:Entra:ClientId"] = Guid.NewGuid().ToString(),
            ["M365:ClientId"] = Guid.NewGuid().ToString(), ["M365:CompanyTenantId"] = "11111111-1111-4111-8111-111111111111",
            ["SecurityLog:S3:Endpoint"] = "https://s3.test", ["SecurityLog:S3:Bucket"] = "security-log", ["SecurityLog:S3:Region"] = "eu-test-1",
        });
        foreach (var (section, name) in new[] { ("Auth:Entra", "portal"), ("M365", "graph"), ("DataProtection", "dataprotection") })
        {
            configuration[section + ":CertificateFile"] = Path.Combine(Root, "certificates", name + ".pfx");
            configuration[section + ":CertificatePasswordFile"] = Path.Combine(Root, "certificates", name + ".password");
        }
        File.WriteAllText(Path.Combine(Root, "runtime-secrets/SecurityLog__S3__AccessKey"), "test-access");
        File.WriteAllText(Path.Combine(Root, "runtime-secrets/SecurityLog__S3__SecretKey"), "test-secret");
        PrivateMaterial.LoadConfiguration(configuration);
        return configuration;
    }
    public void Dispose() => Directory.Delete(Root, recursive: true);
}

public sealed class VpsHostingTests(VpsMaterial material) : IClassFixture<VpsMaterial>
{
    private sealed class Environment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "Sikkerheit";
        public string ContentRootPath { get; set; } = "/tmp";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    [Fact]
    public void Vps_configuration_needs_no_Azure_settings_and_secrets_survive_restart()
    {
        var configuration = material.Configuration();
        ProductionConfiguration.Validate(configuration, new Environment());
        Assert.Equal(ProductionConfiguration.HmacKey(configuration, new Environment(), "Agents:NonceKey"),
            ProductionConfiguration.HmacKey(material.Configuration(), new Environment(), "Agents:NonceKey"));
        Assert.Null(configuration["M365:KeyVaultUri"]);
    }

    [Theory]
    [InlineData("Hosting:AllowSoftwareKeys", "false")]
    [InlineData("Auth:Entra:Credential", "ManagedIdentity")]
    [InlineData("Auth:DevelopmentLogin", "true")]
    [InlineData("Database:EntraAuth", "true")]
    [InlineData("Database:MigrateOnStart", "true")]
    [InlineData("DataProtection:BlobUri", "https://azure.test/")]
    [InlineData("Auth:Entra:ClientId", "00000000-0000-0000-0000-000000000000")]
    public void Unsafe_or_mixed_profiles_cannot_start(string key, string value)
    {
        var configuration = material.Configuration();
        configuration[key] = value;
        Assert.Throws<InvalidOperationException>(() => ProductionConfiguration.Validate(configuration, new Environment()));
    }

    [Fact]
    public void Web_service_must_not_receive_schema_owner_credentials()
    {
        var configuration = material.Configuration();
        configuration["ConnectionStrings:SikkerheitOwner"] = "owner-secret";
        Assert.Throws<InvalidOperationException>(() => ProductionConfiguration.Validate(configuration, new Environment()));
    }

    [Fact]
    public void Restored_web_service_is_closed_until_replay_and_owner_review()
    {
        var configuration = material.Configuration();
        configuration["Restore:Required"] = "true";
        configuration["Restore:GateFile"] = Path.Combine(material.Root, "gate.json");
        File.WriteAllText(configuration["Restore:GateFile"]!, "{\"state\":\"closed\"}");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(configuration["Restore:GateFile"]!, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.Throws<InvalidOperationException>(() => ProductionConfiguration.Validate(configuration, new Environment()));
        File.WriteAllText(configuration["Restore:GateFile"]!, "{\"state\":\"ready\"}");
        ProductionConfiguration.Validate(configuration, new Environment());
    }

    [Fact]
    public void Data_protection_keyring_is_encrypted_and_readable_after_restart()
    {
        var configuration = material.Configuration();
        IServiceProvider Provider()
        {
            var services = new ServiceCollection().AddLogging();
            VpsHosting.ConfigureDataProtection(services, configuration);
            return services.BuildServiceProvider();
        }
        var first = Provider();
        var protectedValue = first.GetRequiredService<IDataProtectionProvider>().CreateProtector("test").Protect("private-cache");
        var second = Provider();
        Assert.Equal("private-cache", second.GetRequiredService<IDataProtectionProvider>().CreateProtector("test").Unprotect(protectedValue));
        var xml = string.Join('\n', Directory.GetFiles(configuration["DataProtection:Directory"]!, "*.xml").Select(File.ReadAllText));
        Assert.Contains("EncryptedData", xml, StringComparison.Ordinal);
        Assert.DoesNotContain("private-cache", xml, StringComparison.Ordinal);
        Assert.DoesNotContain("<masterKey", xml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task File_assertion_has_verifiable_PS256_signature_and_short_unique_lifetime()
    {
        var configuration = material.Configuration();
        var assertion = new FileClientAssertion("client-id", configuration["M365:CertificateFile"]!, configuration["M365:CertificatePasswordFile"]!, TimeProvider.System);
        var jwt = await assertion.CreateAsync("https://login.microsoftonline.com/test/oauth2/v2.0/token", TestContext.Current.CancellationToken);
        var parts = jwt.Split('.');
        static byte[] Decode(string input) => Convert.FromBase64String(input.Replace('-', '+').Replace('_', '/') + new string('=', (4 - input.Length % 4) % 4));
        using var certificate = PrivateMaterial.Certificate(configuration["M365:CertificateFile"]!, configuration["M365:CertificatePasswordFile"]!);
        using var rsa = certificate.GetRSAPublicKey()!;
        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Decode(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        using var payload = JsonDocument.Parse(Decode(parts[1]));
        Assert.Equal(300, payload.RootElement.GetProperty("exp").GetInt64() - payload.RootElement.GetProperty("iat").GetInt64());
        Assert.NotEqual(jwt, await assertion.CreateAsync("https://login.microsoftonline.com/test/oauth2/v2.0/token", TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Initialization_never_replaces_an_existing_directory()
    {
        Assert.Throws<InvalidOperationException>(() => VpsInitCommand.Run(["vps-init", material.Root]));
    }

    [Fact]
    public void Vps_profile_cannot_downgrade_to_the_development_environment()
    {
        Assert.Throws<InvalidOperationException>(() => ProductionConfiguration.Validate(material.Configuration(),
            new Environment { EnvironmentName = "Development" }));
    }

    [Fact]
    public void World_readable_secrets_are_refused()
    {
        if (OperatingSystem.IsWindows()) return;
        var path = Path.Combine(material.Root, "bad-secret");
        File.WriteAllText(path, "do-not-disclose");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.OtherRead);
        var error = Assert.Throws<InvalidOperationException>(() => PrivateMaterial.ReadText(path));
        Assert.DoesNotContain("do-not-disclose", error.Message, StringComparison.Ordinal);
    }
}
