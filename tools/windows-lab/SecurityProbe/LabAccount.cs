using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class LabAccount
{
    internal static (string Name, string Password, string Sid) Create(string root, bool batch = true)
    {
        var p = Program.Profile(root); var id = p["identifier"]!.GetValue<string>(); var name = "SkLab_" + id[..12];
        if (p["testUserName"]!.GetValue<string>() != name || Exists(name)) throw new InvalidDataException("Fresh owned local account required");
        var before = AccountRights.BatchAccounts(); Program.Save(root, "batch-rights-before", before);
        Program.Save(root, "account-intent", new { name, description = "Sikkerheit standalone lab " + id, absentBefore = true });
        var password = "Sk!aA9#" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var user = new UserInfo { Name = name, Password = password, Privilege = 1, Comment = "Sikkerheit standalone lab " + id, Flags = 0x201 };
        Check(NetUserAdd(null, 1, ref user, out _));
        var sid = new NTAccount(Environment.MachineName, name).Translate(typeof(SecurityIdentifier)).Value;
        Program.Save(root, "account-owned", new { name, sid, description = user.Comment, passwordWrittenToFile = false, passwordInCommandLine = false });
        var expiry = checked((uint)DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
        Check(NetUserSetInfo(null, name, 1017, ref expiry, out _));
        var group = ((NTAccount)new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Translate(typeof(NTAccount))).Value.Split('\\')[^1];
        var member = new GroupMember { Name = Environment.MachineName + "\\" + name };
        var status = NetLocalGroupAddMembers(null, group, 3, ref member, 1);
        if (status != 1378) Check(status);
        if (batch) AccountRights.AddBatch(sid);
        return (name, password, sid);
    }

    internal static JsonNode Owned(string root)
    {
        var file = Path.Combine(root, "account-owned.json");
        if (!File.Exists(file)) throw new InvalidDataException("Owned account proof required");
        var owned = JsonNode.Parse(File.ReadAllText(file))!;
        Validate(root, owned["name"]!.GetValue<string>(), owned["sid"]!.GetValue<string>());
        return owned;
    }

    internal static bool Exists(string name)
    {
        var status = NetUserGetInfo(null, name, 1, out var buffer);
        if (status == 2221) return false;
        Check(status); NetApiBufferFree(buffer); return true;
    }

    internal static void Validate(string root, string name, string sid)
    {
        var id = Program.Profile(root)["identifier"]!.GetValue<string>();
        if (name != "SkLab_" + id[..12]) throw new InvalidDataException("Foreign account name refused");
        Check(NetUserGetInfo(null, name, 1, out var buffer));
        try
        {
            var info = Marshal.PtrToStructure<UserInfo>(buffer);
            if (info.Comment != "Sikkerheit standalone lab " + id || info.Privilege != 1
                || new NTAccount(Environment.MachineName, name).Translate(typeof(SecurityIdentifier)).Value != sid)
                throw new InvalidDataException("Account ownership changed; preserve it");
        }
        finally { NetApiBufferFree(buffer); }
    }

    internal static int Remove(string root)
    {
        var owned = Owned(root); var name = owned["name"]!.GetValue<string>(); var sid = owned["sid"]!.GetValue<string>();
        AccountRights.RemoveOwned(sid);
        Check(NetUserDel(null, name));
        var before = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "batch-rights-before.json")))!.AsArray().Select(x => x!.GetValue<string>()).ToArray();
        var after = AccountRights.BatchAccounts();
        var passed = !Exists(name) && before.SequenceEqual(after, StringComparer.Ordinal);
        Program.Save(root, "account-removed", new { passed, accountAbsent = !Exists(name), batchRightAssignmentsRestored = before.SequenceEqual(after, StringComparer.Ordinal) });
        return passed ? 0 : 1;
    }

    private static void Check(uint result) { if (result != 0) throw new Win32Exception(checked((int)result)); }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct UserInfo
    {
        public string? Name, Password; public uint PasswordAge, Privilege; public string? Home, Comment; public uint Flags; public string? Script;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct GroupMember { public string Name; }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserAdd(string? server, uint level, ref UserInfo user, out uint error);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserGetInfo(string? server, string user, uint level, out IntPtr data);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserDel(string? server, string user);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetUserSetInfo(string? server, string user, uint level, ref uint value, out uint error);
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] private static extern uint NetLocalGroupAddMembers(string? server, string group, uint level, ref GroupMember member, uint count);
    [DllImport("netapi32.dll")] private static extern uint NetApiBufferFree(IntPtr data);
}
