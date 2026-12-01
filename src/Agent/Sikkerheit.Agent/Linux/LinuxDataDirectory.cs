using System.Runtime.Versioning;

namespace Sikkerheit.Agent.Linux;

[SupportedOSPlatform("linux")]
internal static class LinuxDataDirectory
{
    internal const string SystemPath = "/var/lib/sikkerheit-agent";
    internal static void Prepare()
    {
        if (LinuxPrivateFiles.EffectiveUid != 0) throw new IOException("Linux service requires root");
        LinuxPrivateFiles.PrivateUmask();
        CheckAncestry(SystemPath);
        Directory.CreateDirectory(SystemPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        LinuxPrivateFiles.CheckDirectory(SystemPath);
        foreach (var item in new DirectoryInfo(SystemPath).EnumerateFileSystemInfos())
        {
            if (item is DirectoryInfo) throw new IOException("Unexpected directory in Linux agent state");
            LinuxPrivateFiles.CheckFile(item.FullName);
        }
        CheckAncestry(AppContext.BaseDirectory);
        var config = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        if (new FileInfo(config).LinkTarget is not null || LinuxPrivateFiles.Owner(config) != 0
            || (File.GetUnixFileMode(config) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw new IOException("Linux agent configuration must be protected");
    }

    private static void CheckAncestry(string path)
    {
        for (var item = new DirectoryInfo(path); item is not null; item = item.Parent)
            if (item.LinkTarget is not null || item.Exists && (LinuxPrivateFiles.Owner(item.FullName) != 0
                || (File.GetUnixFileMode(item.FullName) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0))
                throw new IOException("Linux agent directory ancestry is not protected");
    }
}
