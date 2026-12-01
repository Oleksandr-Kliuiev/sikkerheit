using Microsoft.Extensions.Configuration;

namespace Sikkerheit.Agent.MacOS;

/// <summary>Package defaults stay separate from existing operator configuration across upgrades.</summary>
public static class MacAgentConfiguration
{
    public static IConfigurationBuilder AddPackageAndOperatorSettings(IConfigurationBuilder configuration) => configuration
        .AddJsonFile("appsettings.Package.json", optional: true, reloadOnChange: false)
        .AddJsonFile("appsettings.json", optional: true, reloadOnChange: false);
}
