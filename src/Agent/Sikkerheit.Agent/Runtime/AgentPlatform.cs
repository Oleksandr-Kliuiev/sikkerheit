using System.Runtime.InteropServices;

namespace Sikkerheit.Agent.Runtime;

public static class AgentPlatform
{
    /// <summary>Use the native runtime. Emulated x64 on ARM64 does not validate the ARM collectors or native SQLite.</summary>
    public static bool IsSupported(Architecture os, Architecture process, int build) => os == process &&
        (os == Architecture.X64 && build >= 17763 || os == Architecture.Arm64 && build >= 22000);
}
