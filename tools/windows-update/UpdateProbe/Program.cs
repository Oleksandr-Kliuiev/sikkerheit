using Sikkerheit.Agent.Windows;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

if (args is ["--self-test"]) return FixtureCases.Run();
if (args is ["--fixture-worker", var mode]) return FixtureCases.Worker(mode);
if (args is ["--independent-powershell"]) return PowerShellComparison.Run();
if (args is ["--source-profile"])
{
    var assembly = Assembly.GetExecutingAssembly();
    var sources = assembly.GetManifestResourceNames().Where(name => name.StartsWith("Source.", StringComparison.Ordinal))
        .ToDictionary(name => name[7..], name =>
        {
            using var stream = assembly.GetManifestResourceStream(name)!;
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        });
    Console.WriteLine(JsonSerializer.Serialize(new { sources,
        osArchitecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
        processArchitecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
        framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription }));
    return 0;
}
return UpdateDiagnosticsCommand.Run(args);
