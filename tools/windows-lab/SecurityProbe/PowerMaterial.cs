using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Storage;
using Sikkerheit.Agent.Windows;
using System.Security.Cryptography;
using System.Text;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class PowerMaterial
{
    private static void Guard(string root)
    {
        var p = Program.Profile(root);
        if (p["scenario"]!.GetValue<string>() != "power-reboot" || !p["rebootAllowed"]!.GetValue<bool>()
            || p["origin"]!.GetValue<string>() != "https://127.0.0.1:29845/")
            throw new InvalidDataException("Explicitly approved loopback power lab required");
    }

    internal static int Seed(string root)
    {
        Guard(root);
        StandaloneMaterial.Seed(root);
        SQLitePCL.Batteries_V2.Init();
        var db = new AgentDatabase(@"C:\ProgramData\Sikkerheit\Agent\agent.db");
        var buffer = new BatchBuffer(db, new AgentStateStore(db));
        if (buffer.Count != 0) throw new InvalidDataException("An empty owned queue is required");
        var now = DateTimeOffset.UtcNow;
        for (var i = 1; i <= 2; i++)
        {
            var id = Guid.NewGuid().ToString();
            var bytes = Encoding.UTF8.GetBytes("{\"syntheticPowerFixture\":true,\"scanId\":\"" + id + "\",\"sequence\":" + i + "}");
            buffer.Enqueue(new BufferedBatch(id, i, now, bytes, 0), 1_000_000, 7, now);
        }
        return Snapshot(root);
    }

    internal static int Snapshot(string root)
    {
        Guard(root);
        SQLitePCL.Batteries_V2.Init();
        var db = new AgentDatabase(@"C:\ProgramData\Sikkerheit\Agent\agent.db");
        var state = new AgentStateStore(db);
        var buffer = new BatchBuffer(db, state);
        using var key = new CngDeviceKeyStore().Open() ?? throw new InvalidDataException("Owned CNG key absent");
        var signature = key.Sign([1, 2, 3]);
        if (signature.Length == 0) throw new InvalidDataException("CNG signature failed");
        Program.Save(root, "power-material", new
        {
            passed = true, keyThumbprint = key.PublicKey.Thumbprint(), keyProtection = key.KeyProtection,
            cngSigns = true, lastAssignedSequence = state.GetLong("lastAssignedSequence"),
            batches = buffer.All().Select(b => new { b.ScanId, b.Sequence, bytes = b.Body.Length,
                sha256 = Convert.ToHexStringLower(SHA256.HashData(b.Body)) }).ToArray(),
            scope = "Two synthetic bodies queued through the qualified production BatchBuffer; no backend enrollment"
        });
        return 0;
    }
}
