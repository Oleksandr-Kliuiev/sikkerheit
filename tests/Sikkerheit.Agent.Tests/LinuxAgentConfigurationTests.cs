using Microsoft.Extensions.Configuration;
using Sikkerheit.Agent.Linux;

namespace Sikkerheit.Agent.Tests;

public sealed class LinuxAgentConfigurationTests
{
    [Fact]
    public void Operator_settings_override_package_defaults_and_keep_proxy()
    {
        var directory = Path.Combine(Path.GetTempPath(), "sikkerheit-config-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            File.WriteAllText(Path.Combine(directory, "appsettings.Package.json"), """{"Agent":{"ServerUrl":"https://package.invalid","PublicStatusEnabled":true}}""");
            File.WriteAllText(Path.Combine(directory, "appsettings.json"), """{"Agent":{"ServerUrl":"https://operator.invalid","Proxy":"http://proxy.invalid:8080"}}""");
            var builder = new ConfigurationBuilder().SetBasePath(directory);
            LinuxAgentConfiguration.AddPackageAndOperatorSettings(builder);
            builder.AddInMemoryCollection(new Dictionary<string, string?> { ["Agent:ServerUrl"] = "https://env.invalid" });
            var config = builder.Build();
            Assert.Equal("https://env.invalid", config["Agent:ServerUrl"]);
            Assert.Equal("http://proxy.invalid:8080", config["Agent:Proxy"]);
            Assert.Equal("True", config["Agent:PublicStatusEnabled"]);
            Assert.Contains("operator.invalid", File.ReadAllText(Path.Combine(directory, "appsettings.json")), StringComparison.Ordinal);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void Fresh_install_uses_package_defaults_without_operator_file()
    {
        var directory = Path.Combine(Path.GetTempPath(), "sikkerheit-config-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            File.WriteAllText(Path.Combine(directory, "appsettings.Package.json"), """{"Agent":{"ServerUrl":"https://package.invalid","PublicStatusEnabled":true}}""");
            var config = LinuxAgentConfiguration.AddPackageAndOperatorSettings(new ConfigurationBuilder().SetBasePath(directory)).Build();
            Assert.Equal("https://package.invalid", config["Agent:ServerUrl"]);
            Assert.Equal("True", config["Agent:PublicStatusEnabled"]);
            Assert.False(File.Exists(Path.Combine(directory, "appsettings.json")));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
