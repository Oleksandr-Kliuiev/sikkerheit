using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using System.Runtime.Versioning;
using Sikkerheit.Agent.Keys;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Windows;

/// <summary>Public proof for an Atera technician to compare with the portal before approving a new device.</summary>
[SupportedOSPlatform("windows")]
public static class RegistrationProofCommand
{
    public static int Run()
    {
        using var registry = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Sikkerheit\Agent");
        var dataDirectory = registry?.GetValue("DataDirectory") as string;
        var database = new AgentPaths(string.IsNullOrWhiteSpace(dataDirectory)
            ? new AgentOptions().DataDirectory : dataDirectory).Database;
        if (!File.Exists(database)) return 1;
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false,
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "select value from kv where key = $key";
        command.Parameters.AddWithValue("$key", StateKeys.PendingApprovalId);
        if (command.ExecuteScalar() is not string requestId || !Guid.TryParse(requestId, out var parsed)) return 1;
        using var key = new CngDeviceKeyStore().Open();
        if (key is null) return 1;
        Console.WriteLine($"computerName={Environment.MachineName}");
        Console.WriteLine($"verificationCode={parsed.ToString("N")[..8]}-{key.PublicKey.Thumbprint()[..16]}");
        return 0;
    }
}
