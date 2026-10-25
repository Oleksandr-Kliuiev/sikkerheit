using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace Sikkerheit.WindowsSecurityProbe;

internal static class StandardUserTask
{
    internal static string Name(string root) => "Sikkerheit-Standalone-" + Program.Profile(root)["identifier"]!.GetValue<string>();
    private static dynamic Scheduler() { dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!; service.Connect(); return service; }

    internal static int StartControl(string root)
    {
        var p = Program.Profile(root); var id = p["identifier"]!.GetValue<string>(); var folder = p["publicRoot"]!.GetValue<string>();
        if (folder != @"C:\Users\Public\SikkerheitUserLab-" + id || File.ReadAllText(Path.Combine(folder, "owner.txt")).Trim() != id)
            throw new InvalidDataException("Owned public root required");
        dynamic service = Scheduler(); dynamic parent = service.GetFolder(@"\");
        try
        {
            try { var existing = parent.GetTask(Name(root)); Marshal.FinalReleaseComObject(existing); throw new InvalidDataException("Existing user task refused"); }
            catch (Exception e) when (e.HResult == unchecked((int)0x80070002)) { }
            var account = LabAccount.Create(root);
            // Only this test SID gets RX. Evidence output is a separate user-writable directory.
            foreach (var entry in Directory.EnumerateFileSystemEntries(folder, "*", SearchOption.AllDirectories).Prepend(folder))
            {
                var sid = new SecurityIdentifier(account.Sid);
                if (Directory.Exists(entry))
                {
                    var info = new DirectoryInfo(entry); var acl = info.GetAccessControl();
                    acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow)); info.SetAccessControl(acl);
                }
                else
                {
                    var info = new FileInfo(entry); var acl = info.GetAccessControl(); acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow)); info.SetAccessControl(acl);
                }
            }
            Directory.CreateDirectory(Path.Combine(folder, "results"));
            var output = new DirectoryInfo(Path.Combine(folder, "results")); var outputAcl = output.GetAccessControl();
            outputAcl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(account.Sid), FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow)); output.SetAccessControl(outputAcl);
            WriteConfig(root, account.Sid, true);
            dynamic task = service.NewTask(0);
            task.RegistrationInfo.Description = "Sikkerheit standalone lab " + id;
            task.Principal.UserId = Environment.MachineName + "\\" + account.Name;
            task.Principal.LogonType = 1; task.Principal.RunLevel = 0;
            task.Settings.ExecutionTimeLimit = "PT3M"; task.Settings.AllowDemandStart = true;
            task.Settings.DisallowStartIfOnBatteries = false; task.Settings.StopIfGoingOnBatteries = false;
            dynamic action = task.Actions.Create(0); action.Path = Path.Combine(folder, "Sikkerheit.WindowsSecurityProbe.exe");
            action.Arguments = "standalone-user \"" + Path.Combine(folder, "user-config.json") + "\""; action.WorkingDirectory = folder;
            dynamic registered = parent.RegisterTaskDefinition(Name(root), task, 2, Environment.MachineName + "\\" + account.Name, account.Password, 1, null);
            Program.Save(root, "user-task-owned", new { name = Name(root), userSid = account.Sid, logonType = "Password", runLevel = "Limited", passwordExported = false });
            registered.Run(null);
            return 0;
        }
        finally { Marshal.FinalReleaseComObject(parent); Marshal.FinalReleaseComObject(service); }
    }

    internal static void WriteConfig(string root, string sid, bool control)
    {
        var profile = Program.Profile(root); var folder = profile["publicRoot"]!.GetValue<string>();
        var provider = control ? null : JsonNode.Parse(File.ReadAllText(Path.Combine(root, "material-seeded.json")))!["provider"]!.GetValue<string>();
        File.WriteAllText(Path.Combine(folder, "user-config.json"), new JsonObject
        {
            ["identifier"] = profile["identifier"]!.GetValue<string>(), ["operatorSid"] = sid, ["tokenControlOnly"] = control, ["keyProvider"] = provider,
        }.ToJsonString());
    }

    private static void Verify(string root, dynamic task)
    {
        var owned = LabAccount.Owned(root); var p = Program.Profile(root); var folder = p["publicRoot"]!.GetValue<string>();
        var principal = (string)task.Definition.Principal.UserId;
        var principalSid = principal.StartsWith("S-1-", StringComparison.Ordinal)
            ? new SecurityIdentifier(principal).Value : new NTAccount(principal).Translate(typeof(SecurityIdentifier)).Value;
        if (principalSid != owned["sid"]!.GetValue<string>()) throw new InvalidDataException("Task principal SID drift");
        if ((int)task.Definition.Actions.Count != 1 || (string)task.Definition.Actions.Item(1).Path != Path.Combine(folder, "Sikkerheit.WindowsSecurityProbe.exe")
            || (string)task.Definition.Actions.Item(1).Arguments != "standalone-user \"" + Path.Combine(folder, "user-config.json") + "\""
            || (int)task.Definition.Principal.LogonType != 1 || (int)task.Definition.Principal.RunLevel != 0)
            throw new InvalidDataException("Foreign user task refused");
    }

    internal static int RunFull(string root)
    {
        dynamic service = Scheduler(); dynamic folder = service.GetFolder(@"\");
        try
        {
            dynamic task = folder.GetTask(Name(root)); Verify(root, task);
            if ((int)task.State == 4) throw new InvalidDataException("Previous user process still running");
            var owned = LabAccount.Owned(root); WriteConfig(root, owned["sid"]!.GetValue<string>(), false);
            task.Run(null); return 0;
        }
        finally { Marshal.FinalReleaseComObject(folder); Marshal.FinalReleaseComObject(service); }
    }

    internal static int RemoveTask(string root)
    {
        dynamic service = Scheduler(); dynamic folder = service.GetFolder(@"\");
        try
        {
            dynamic task;
            try { task = folder.GetTask(Name(root)); } catch (Exception e) when (e.HResult == unchecked((int)0x80070002)) { return 0; }
            Verify(root, task);
            if ((int)task.State == 4) task.Stop(0);
            folder.DeleteTask(Name(root), 0);
            Program.Save(root, "user-task-removed", new { passed = true, taskCredentialsRemoved = true }); return 0;
        }
        finally { Marshal.FinalReleaseComObject(folder); Marshal.FinalReleaseComObject(service); }
    }
}
