using System.Runtime.InteropServices;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.Agent.Tests;

public sealed class PlatformTests
{
    [Theory]
    [InlineData(Architecture.X64, Architecture.X64, 17763, true)]
    [InlineData(Architecture.X64, Architecture.X64, 17762, false)]
    [InlineData(Architecture.Arm64, Architecture.Arm64, 22000, true)]
    [InlineData(Architecture.Arm64, Architecture.Arm64, 28000, true)]
    [InlineData(Architecture.Arm64, Architecture.X64, 28000, false)]
    [InlineData(Architecture.Arm64, Architecture.Arm64, 19045, false)]
    [InlineData(Architecture.X64, Architecture.Arm64, 28000, false)]
    [InlineData(Architecture.X86, Architecture.X86, 28000, false)]
    public void Only_native_supported_64_bit_windows_targets_are_allowed(Architecture os, Architecture process, int build, bool expected) =>
        Assert.Equal(expected, AgentPlatform.IsSupported(os, process, build));
}
