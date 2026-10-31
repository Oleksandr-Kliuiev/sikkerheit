using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        // Never open a desktop or run this application on behalf of another user from the service/MSI.
        if (WindowsIdentity.GetCurrent().IsSystem) return 5;
        if (args.Length == 2 && args[0] == "--verify-ui")
        {
            ApplicationConfiguration.Initialize();
            return UiVerification.Run(args[1]);
        }
        if (!Environment.UserInteractive || Process.GetCurrentProcess().SessionId == 0) return 5;
        if (args.Length > 1 || args.Length == 1 && args[0] != "--background") return 87;
        var background = args.Length == 1;
        using var singleton = new Mutex(true, @"Local\Sikkerheit.Tray." + WindowsIdentity.GetCurrent().User!.Value, out var first);
        if (!first)
        {
            if (!background) DesktopNative.ShowExistingCard();
            return 0;
        }
        ApplicationConfiguration.Initialize();
        var text = new NorwegianText(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "nn");
        DesktopNative.RegisterRestart();
        using var context = new TrayContext(text, background);
        Application.Run(context);
        return 0;
    }
}
