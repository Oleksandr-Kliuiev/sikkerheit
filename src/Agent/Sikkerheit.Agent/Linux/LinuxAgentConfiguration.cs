using Microsoft.Extensions.Configuration;

namespace Sikkerheit.Agent.Linux;

/// <summary>Package defaults precede operator configuration and environment overrides.</summary>
public static class LinuxAgentConfiguration
{
    public static IConfigurationBuilder AddPackageAndOperatorSettings(IConfigurationBuilder configuration) => configuration
        .AddJsonFile("appsettings.Package.json", optional: true, reloadOnChange: false)
        .AddJsonFile("appsettings.json", optional: true, reloadOnChange: false);
}
