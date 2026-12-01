using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Sikkerheit.Agent.Collectors.MacOS;

internal static partial class MacSecurityFacts
{
    public static CollectorOutcome ScreenLock(IMacCommands commands, CancellationToken ct)
    {
        // A root/SSH user's preferences are not evidence of the interactive user's configuration.
        var uid = commands.Run("/usr/bin/id", ct, "-u");
        var console = commands.Run("/usr/bin/stat", ct, "-f", "%u", "/dev/console");
        if (uid.ExitCode != 0 || console.ExitCode != 0 || !int.TryParse(uid.Output, out var processUid)
            || !int.TryParse(console.Output, out var consoleUid) || consoleUid < 500
            || processUid != 0 && processUid != consoleUid) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        MacCommandResult UserRead(string path, params string[] args) => processUid == consoleUid
            ? commands.Run(path, ct, args) : commands.RunAsConsoleUser(consoleUid, path, ct, args);
        var status = UserRead("/usr/sbin/sysadminctl", "-screenLock", "status");
        var (required, delay) = ParseLock(status.ExitCode == 0 ? status.Output : "");
        var power = commands.Run("/usr/bin/pmset", ct, "-g", "custom");
        var (idle, complete) = ParsePower(power.ExitCode == 0 ? power.Output : "");
        var saver = UserRead("/usr/bin/defaults", "-currentHost", "read", "com.apple.screensaver", "idleTime");
        int? saverSeconds = saver.ExitCode == 0 && int.TryParse(saver.Output, NumberStyles.None,
            CultureInfo.InvariantCulture, out var seconds) && seconds >= 0 ? seconds : null;
        var after = commands.Run("/usr/bin/stat", ct, "-f", "%u", "/dev/console");
        if (after.ExitCode != 0 || after.Output != console.Output) return CollectorOutcome.Unavailable(ReasonCodes.TemporaryError);
        return CollectorOutcome.Collected(new JsonObject { ["scope"] = "console_user", ["passwordRequired"] = required,
            ["passwordDelaySeconds"] = delay, ["maxDisplayIdleSeconds"] = idle,
            ["screenSaverIdleSeconds"] = saverSeconds, ["powerProfilesComplete"] = complete });
    }

    internal static (bool? Required, int? Delay) ParseLock(string text)
    {
        if (text == "screenLock delay is immediate") return (true, 0);
        if (text is "screenLock delay is off" or "screenLock is off") return (false, null);
        var match = LockSeconds().Match(text);
        return match.Success && int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var delay)
            ? (true, delay) : (null, null);
    }

    // sysadminctl uses stderr for status; retain only the closed status phrase, never its diagnostic prefix.
    internal static string LockOutput(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length != 1) return "";
        var line = lines[0].Trim(); var index = line.IndexOf("screenLock ", StringComparison.Ordinal);
        if (index < 0) return "";
        var phrase = line[index..];
        return ParseLock(phrase).Required is null ? "" : phrase;
    }

    internal static (int? MaximumSeconds, bool Complete) ParsePower(string text)
    {
        var values = new List<int?>(); var profile = -1;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.EndsWith(':'))
            {
                if (line is not ("Battery Power:" or "AC Power:" or "UPS Power:")) return (null, false);
                values.Add(null); profile++; continue;
            }
            if (!line.StartsWith("displaysleep", StringComparison.Ordinal)) continue;
            var tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (profile < 0 || values[profile] is not null || tokens.Length != 2 || tokens[0] != "displaysleep"
                || !int.TryParse(tokens[1], NumberStyles.None, CultureInfo.InvariantCulture, out var minutes)
                || minutes > int.MaxValue / 60) return (null, false);
            values[profile] = minutes * 60;
        }
        if (values.Count == 0 || values.Any(v => v is null)) return (null, false);
        return (values.Contains(0) ? 0 : values.Max(), true);
    }

    public static CollectorOutcome SecurityUpdates(IMacCommands commands, CancellationToken ct)
    {
        var config = Receipt(commands.Run("/usr/sbin/pkgutil", ct, "--pkg-info-plist", "com.apple.pkg.XProtectPlistConfigData"));
        var payload = Receipt(commands.Run("/usr/sbin/pkgutil", ct, "--pkg-info-plist", "com.apple.pkg.XProtectPayloads"));
        bool? Preference(string name)
        {
            var result = commands.Run("/usr/bin/defaults", ct, "read", "/Library/Preferences/com.apple.SoftwareUpdate", name);
            return result.ExitCode == 0 && result.Output is "0" or "1" ? result.Output == "1" : null;
        }
        var critical = Preference("CriticalUpdateInstall"); var data = Preference("ConfigDataInstall");
        string? Bundle(string name, string identifier) => BundleVersion(commands.Run("/usr/bin/plutil", ct,
            "-convert", "xml1", "-o", "-", "/Library/Apple/System/Library/CoreServices/" + name + "/Contents/Info.plist"), identifier);
        bool? automatic = critical == false || data == false ? false : critical == true && data == true ? true : null;
        return CollectorOutcome.Collected(new JsonObject { ["configurationVersion"] = config.Version,
            ["configurationInstalledAt"] = config.At, ["payloadVersion"] = payload.Version,
            ["payloadInstalledAt"] = payload.At, ["automaticSecurityUpdatesEnabled"] = automatic,
            ["configurationBundleVersion"] = Bundle("XProtect.bundle", "com.apple.XProtect"),
            ["payloadBundleVersion"] = Bundle("XProtect.app", "com.apple.XProtectFramework.XProtect") });
    }

    // A bundle's declared version is distinct from an installer receipt, the vendor's latest version or active protection.
    internal static string? BundleVersion(MacCommandResult result, string identifier)
    {
        if (result.ExitCode != 0 || result.Output.Length > 65536) return null;
        try
        {
            using var reader = XmlReader.Create(new StringReader(result.Output), new XmlReaderSettings
                { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 65536 });
            var depth = 0;
            using (var bounds = XmlReader.Create(new StringReader(result.Output), new XmlReaderSettings
                { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 65536 }))
                while (bounds.Read()) depth = Math.Max(depth, bounds.Depth);
            if (depth > 32) return null;
            var entries = XDocument.Load(reader).Root?.Element("dict")?.Elements().ToArray() ?? [];
            string? Value(string key) => entries.Select((e, i) => (e, i)).Where(x => x.e.Name == "key" && x.e.Value == key)
                .Select(x => x.i + 1 < entries.Length && entries[x.i + 1].Name == "string" ? entries[x.i + 1].Value : null).SingleOrDefault();
            var version = Value("CFBundleShortVersionString");
            return Value("CFBundleIdentifier") == identifier && version is not null && VersionPattern().IsMatch(version) ? version : null;
        }
        catch (Exception error) when (error is XmlException or InvalidOperationException) { return null; }
    }

    internal static (string? Version, string? At) Receipt(MacCommandResult result)
    {
        if (result.ExitCode != 0 || result.Output.Length > 65536) return (null, null);
        try
        {
            using (var bounds = XmlReader.Create(new StringReader(result.Output), new XmlReaderSettings
                { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 65536 }))
                while (bounds.Read()) if (bounds.Depth > 32) return (null, null);
            using var reader = XmlReader.Create(new StringReader(result.Output), new XmlReaderSettings
                { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 65536 });
            var elements = XDocument.Load(reader).Root?.Element("dict")?.Elements().ToArray() ?? [];
            string? Value(string key) => elements.Select((e, i) => (e, i)).Where(x => x.e.Name == "key" && x.e.Value == key)
                .Select(x => x.i + 1 < elements.Length ? elements[x.i + 1].Value : null).SingleOrDefault();
            var version = Value("pkg-version"); var installed = Value("install-time");
            if (version is null || !VersionPattern().IsMatch(version)) version = null;
            var at = long.TryParse(installed, NumberStyles.None, CultureInfo.InvariantCulture, out var unix)
                && unix <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) : null;
            return (version, at);
        }
        catch (Exception error) when (error is XmlException or InvalidOperationException) { return (null, null); }
    }

    [GeneratedRegex(@"^screenLock delay is ([0-9]{1,10}) seconds$")]
    private static partial Regex LockSeconds();
    [GeneratedRegex(@"^[0-9]{1,10}(?:\.[0-9]{1,10}){0,4}$")]
    private static partial Regex VersionPattern();
}
