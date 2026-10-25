using Microsoft.Extensions.Configuration;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.Platform;

public sealed class TemporaryS3MaterialTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sikkerheit-session-").FullName;
    private string Save(string name, string value)
    {
        var path = Path.Combine(_root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, value);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }
    private ConfigurationManager Settings() => new()
    {
        ["Secrets:Directory"] = _root,
    };

    [Fact]
    public void Runtime_and_restore_sessions_are_loaded_from_their_own_private_files()
    {
        Save("SecurityLog__S3__SessionToken", "runtime-token");
        Save("SecurityLog__S3__CredentialsExpireAt", "2026-10-19T01:00:00Z");
        Save("restore/Restore__S3__AccessKey", "readonly-key");
        Save("restore/Restore__S3__SecretKey", "readonly-secret");
        Save("restore/Restore__S3__SessionToken", "readonly-token");
        Save("restore/Restore__S3__CredentialsExpireAt", "2026-10-19T02:00:00Z");
        var settings = Settings();
        settings["Secrets:RestoreDirectory"] = Path.Combine(_root, "restore");
        PrivateMaterial.LoadConfiguration(settings);
        Assert.Equal("runtime-token", settings["SecurityLog:S3:SessionToken"]);
        Assert.Equal("readonly-token", settings["Restore:S3:SessionToken"]);
        Assert.NotEqual(settings["SecurityLog:S3:CredentialsExpireAt"], settings["Restore:S3:CredentialsExpireAt"]);
    }

    [Fact]
    public void Static_restore_directory_clears_ambient_optional_session()
    {
        Save("restore/Restore__S3__AccessKey", "readonly-key");
        Save("restore/Restore__S3__SecretKey", "readonly-secret");
        var settings = Settings();
        settings["Secrets:RestoreDirectory"] = Path.Combine(_root, "restore");
        settings["Restore:S3:SessionToken"] = "unrelated-ambient-token";
        settings["Restore:S3:CredentialsExpireAt"] = "2026-10-19T02:00:00Z";
        PrivateMaterial.LoadConfiguration(settings);
        Assert.Null(settings["Restore:S3:SessionToken"]);
        Assert.Null(settings["Restore:S3:CredentialsExpireAt"]);
    }

    [Fact]
    public void Unsafe_optional_secret_permissions_are_not_ignored()
    {
        if (OperatingSystem.IsWindows()) return;
        var path = Save("SecurityLog__S3__SessionToken", "never-log-this-token");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.OtherRead);
        var error = Assert.Throws<InvalidOperationException>(() => PrivateMaterial.LoadConfiguration(Settings()));
        Assert.DoesNotContain("never-log-this-token", error.Message, StringComparison.Ordinal);
    }

    public void Dispose() => Directory.Delete(_root, true);
}
