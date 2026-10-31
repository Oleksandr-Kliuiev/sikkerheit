using Sikkerheit.Agent.Collectors.MacOS;

namespace Sikkerheit.Agent.Tests;

public sealed class XProtectBundleTests
{
    private static string Bundle(string identifier, string version) => $"<plist><dict><key>CFBundleIdentifier</key><string>{identifier}</string><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>";

    [Fact]
    public void Bundle_version_requires_the_exact_identifier_and_does_not_use_the_generic_build_number()
    {
        var plist = Bundle("com.apple.XProtect", "5368").Replace("</dict>", "<key>CFBundleVersion</key><string>1</string></dict>");
        Assert.Equal("5368", MacSecurityFacts.BundleVersion(new(0, plist), "com.apple.XProtect"));
        Assert.Null(MacSecurityFacts.BundleVersion(new(0, plist), "com.apple.XProtectFramework.XProtect"));
        Assert.Null(MacSecurityFacts.BundleVersion(new(1, plist), "com.apple.XProtect"));
        Assert.Null(MacSecurityFacts.BundleVersion(new(0, Bundle("com.apple.XProtect", "preview")), "com.apple.XProtect"));
    }

    [Fact]
    public void Malformed_duplicate_oversized_and_entity_documents_are_not_versions()
    {
        foreach (var text in new[] { "not a plist", new string('x', 65537),
            Bundle("com.apple.XProtect", "5368").Replace("</dict>", "<key>CFBundleIdentifier</key><string>com.apple.XProtect</string></dict>"),
            "<!DOCTYPE plist [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><plist><dict><key>CFBundleIdentifier</key><string>&x;</string></dict></plist>" })
            Assert.Null(MacSecurityFacts.BundleVersion(new(0, text), "com.apple.XProtect"));
    }

    [Fact]
    public void Read_command_allowlist_cannot_be_used_to_rewrite_plists_or_read_arbitrary_files()
    {
        const string file = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";
        Assert.True(MacCommands.IsAllowed("/usr/bin/plutil", ["-convert", "xml1", "-o", "-", file]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/plutil", ["-convert", "xml1", file]));
        Assert.False(MacCommands.IsAllowed("/usr/bin/plutil", ["-convert", "xml1", "-o", "-", "/private/secret.plist"]));
    }
}
