using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class RdpAccount
{
    internal static int Create(string root)
    {
        var p = Program.Profile(root);
        if (p["scenario"]!.GetValue<string>() != "rdp-user-session") throw new InvalidDataException("RDP lab required");
        var account = LabAccount.Create(root, batch: false);
        var owned = LabAccount.Owned(root);
        owned["passwordWrittenToFile"] = true;
        owned["passwordScope"] = "Owned SYSTEM/admin staging, SSH transport, private Mac file; deleted after NLA login";
        Program.Save(root, "account-owned", owned);
        File.WriteAllText(Path.Combine(root, "rdp-credential.private.txt"), account.Password);
        StandardUserTask.WriteConfig(root, account.Sid, false);
        var config = Path.Combine(p["publicRoot"]!.GetValue<string>(), "user-config.json");
        var value = JsonNode.Parse(File.ReadAllText(config))!;
        value["rdpSession"] = true; File.WriteAllText(config, value.ToJsonString());
        return 0;
    }
}
