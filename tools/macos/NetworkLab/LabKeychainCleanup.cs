using System.Text.Json;
using Sikkerheit.Agent.MacOS;

namespace Sikkerheit.MacNetworkLab;

internal static class LabKeychainCleanup
{
    internal static int Run(string labNamespace)
    {
        try
        {
            // ApprovedLab validates the lab-only prefix/UUID. Never accept a production tag or another run's tag.
            if (AgentSession.ApprovedLab != labNamespace) return 2;
            var keys = new KeychainDeviceKeyStore(labNamespace + ".device");
            var secrets = new KeychainSecretProtector(labNamespace + ".enrollment");
            keys.Delete();
            secrets.DeleteSecrets();
            using var absent = keys.Open();
            if (absent is not null) return 1;
            Console.WriteLine(JsonSerializer.Serialize(new { ownLabKeysRemoved = true,
                deviceKeyAbsent = true, enrollmentKeyDeleteSucceeded = true, productionTagsUsed = false }));
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(JsonSerializer.Serialize(new { ownLabKeysRemoved = false, errorType = error.GetType().Name }));
            return 1;
        }
    }
}
