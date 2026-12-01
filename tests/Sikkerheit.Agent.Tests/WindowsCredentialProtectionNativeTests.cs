using System.Diagnostics;
using System.Runtime.Versioning;
using Sikkerheit.Agent.Collectors.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class WindowsCredentialProtectionNativeTests
{
    public static bool Windows => OperatingSystem.IsWindows();

    [Fact(SkipUnless = nameof(Windows), Skip = "Native Windows read-only process metadata")]
    [SupportedOSPlatform("windows")]
    public void Another_process_cannot_be_reported_as_the_lsa_process()
    {
        Assert.Null(CredentialProtectionFacts.ProcessProtectionLevel(Environment.ProcessId));
        Assert.Null(CredentialProtectionFacts.ProcessProtectionLevel(0));
        Assert.Null(CredentialProtectionFacts.ProcessProtectionLevel(-1));
    }
}
