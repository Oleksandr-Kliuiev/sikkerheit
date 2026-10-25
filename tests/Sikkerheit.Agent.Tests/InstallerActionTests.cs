using System.Security.Principal;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class InstallerActionTests
{
    [Fact]
    public void Installer_actions_refuse_unknown_verbs_without_starting_the_service()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(WindowsIdentity.GetCurrent().IsSystem ? 87 : 5, InstallerActions.Run("--installer-arbitrary-command"));
    }

    [Fact]
    public void An_interactive_administrator_cannot_run_deferred_system_actions()
    {
        if (!OperatingSystem.IsWindows() || WindowsIdentity.GetCurrent().IsSystem) return;
        Assert.Equal(5, InstallerActions.Run("--installer-configure-recovery"));
        Assert.Equal(5, InstallerActions.Run("--installer-remove-data"));
    }
}
