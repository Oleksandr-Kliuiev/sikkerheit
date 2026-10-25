using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("macos")]

// Only the check list is needed by the linked synthetic backend. It receives real, schema-validated MAC observations.
namespace Sikkerheit.Agent.Tests;
internal static class StubCollectors
{
    internal static string[] CheckIds => Sikkerheit.Contracts.AgentPlatforms.Checks("macos").ToArray();
}
