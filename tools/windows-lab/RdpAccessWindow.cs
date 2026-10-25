// Temporary .NET Framework WinForms launcher. Compiled by the lab's existing Windows csc.exe.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using System.Collections.Generic;

internal class RdpAccessWindow : Form
{
    private readonly string root;
    private readonly TextBox status = new TextBox();
    private readonly Button run = new Button();
    private readonly Timer timer = new Timer();
    private bool displayed;
    [STAThread] public static void Main(string[] args)
    {
        if (args.Length != 1 || !File.Exists(Path.Combine(args[0], "owner.txt"))) return;
        Application.EnableVisualStyles(); Application.Run(new RdpAccessWindow(args[0]));
    }
    private RdpAccessWindow(string folder)
    {
        root = folder; Text = "Sikkerheit RDP standard-user access test"; Size = new Size(850, 570);
        StartPosition = FormStartPosition.CenterScreen;
        run.Text = "Run access checks"; run.Dock = DockStyle.Top; run.Height = 55;
        status.Multiline = true; status.ReadOnly = true; status.Dock = DockStyle.Fill; status.Font = new Font("Consolas", 11);
        status.Text = "Actual graphical desktop\r\nUser: " + Environment.UserDomainName + "\\" + Environment.UserName +
            "\r\nGUI PID: " + Process.GetCurrentProcess().Id + "   Session: " + Process.GetCurrentProcess().SessionId +
            "\r\n\r\nClick the button to check the installed agent with this user's primary token.";
        Controls.Add(status); Controls.Add(run);
        run.Click += delegate {
            run.Enabled = false;
            var start = new ProcessStartInfo(Path.Combine(root, "Sikkerheit.WindowsSecurityProbe.exe"), "standalone-user \"" + Path.Combine(root, "user-config.json") + "\"");
            start.UseShellExecute = false; start.CreateNoWindow = true; Process.Start(start); timer.Start();
        };
        timer.Interval = 500;
        timer.Tick += delegate {
            var path = Path.Combine(root, "results", "user-result.json"); if (displayed || !File.Exists(path)) return;
            var json = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
            var identity = (Dictionary<string, object>)json["identity"];
            status.AppendText("\r\n\r\nResult: " + ((bool)json["passed"] ? "PASS" : "FAIL") +
                "\r\nPrimary SID: " + identity["primarySid"] + "\r\nIntegrity: " + identity["integritySid"] +
                "\r\nAdmin: " + identity["administrator"] + "   Impersonating: " + identity["threadImpersonating"] + "\r\n");
            if (json["access"] != null) foreach (var item in (System.Collections.IEnumerable)((Dictionary<string, object>)json["access"])["checks"])
            {
                var check = (Dictionary<string, object>)item;
                status.AppendText("\r\n" + ((bool)check["passed"] ? "PASS  " : "FAIL  ") + check["name"]);
            }
            displayed = true; timer.Stop();
        };
    }
}
