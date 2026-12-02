using System.Text.Json;
using System.Text.RegularExpressions;

namespace Sikkerheit.Host.Installation;

/// <summary>
/// One Atera customer whose employees get install invitations. A campaign is a folder under the install directory
/// (on the VPS /var/lib/sikkerheit/files/installation/&lt;key&gt;): campaign.json plus the customer's signed Atera installer.
/// Adding a customer is adding a folder; no configuration change or restart.
/// </summary>
public sealed record InstallCampaign(string Key, string Name, long AteraCustomerId, string? AteraFolderName,
    string InstallerPath, string InstallerFileName, int LinkDays, string? SupportPhone);

public sealed class InstallInvitationOptions
{
    public const string VpsDirectory = "/var/lib/sikkerheit/files/installation";

    /// <summary>The folder with one sub-folder per campaign; empty means the VPS default.</summary>
    public string? Directory { get; set; }

    /// <summary>How often the Atera agents of a campaign with a downloaded, not yet installed invitation are read.</summary>
    public int CheckSeconds { get; set; } = 60;

    public string Root => string.IsNullOrWhiteSpace(Directory) ? VpsDirectory : Directory;
}

public sealed partial class InstallCampaigns(InstallInvitationOptions options, ILogger<InstallCampaigns> logger)
{
    private const long MaxManifestBytes = 4096;
    private const long MaxInstallerBytes = 64L * 1024 * 1024;

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,62}$")]
    public static partial Regex KeyPattern();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.msi$")]
    private static partial Regex InstallerName();

    /// <summary>The valid campaigns, by name; a folder with a broken manifest is left out and logged, never guessed.</summary>
    public IReadOnlyList<InstallCampaign> List()
    {
        var root = options.Root;
        if (!System.IO.Directory.Exists(root)) return [];
        var result = new List<InstallCampaign>();
        foreach (var folder in System.IO.Directory.EnumerateDirectories(root).Order(StringComparer.Ordinal))
        {
            var campaign = Read(folder);
            if (campaign is not null) result.Add(campaign);
        }
        return result.OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    public InstallCampaign? Find(string key) =>
        KeyPattern().IsMatch(key) ? Read(Path.Combine(options.Root, key)) : null;

    private InstallCampaign? Read(string folder)
    {
        var key = Path.GetFileName(folder);
        if (!KeyPattern().IsMatch(key) || !System.IO.Directory.Exists(folder)) return null;
        try
        {
            var manifest = new FileInfo(Path.Combine(folder, "campaign.json"));
            if (!manifest.Exists || manifest.Length > MaxManifestBytes || manifest.LinkTarget is not null)
                throw new InvalidDataException("manifest");
            using var json = JsonDocument.Parse(File.ReadAllBytes(manifest.FullName));
            var root = json.RootElement;
            var name = Text(root, "name", 120) ?? throw new InvalidDataException("name");
            var customer = root.TryGetProperty("ateraCustomerId", out var id) && id.TryGetInt64(out var value) && value > 0
                ? value : throw new InvalidDataException("ateraCustomerId");
            var installer = Text(root, "installer", 128) is { } file && InstallerName().IsMatch(file)
                ? file : throw new InvalidDataException("installer");
            var days = root.TryGetProperty("linkDays", out var d) ? (d.TryGetInt32(out var n) && n is >= 1 and <= 60 ? n
                : throw new InvalidDataException("linkDays")) : 14;
            var path = Path.Combine(folder, installer);
            var info = new FileInfo(path);
            if (!info.Exists || info.LinkTarget is not null || info.Length is < 1024 or > MaxInstallerBytes)
                throw new InvalidDataException("installer_file");
            return new InstallCampaign(key, name, customer, Text(root, "ateraFolderName", 120), path, installer, days,
                Text(root, "supportPhone", 40));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            logger.LogWarning("Install campaign {Key} skipped ({Reason})", key,
                error is InvalidDataException ? error.Message : error.GetType().Name);
            return null;
        }
    }

    private static string? Text(JsonElement root, string field, int max)
    {
        if (!root.TryGetProperty(field, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        var text = value.ValueKind == JsonValueKind.String ? value.GetString()!.Trim() : throw new InvalidDataException(field);
        if (text.Length == 0) return null;
        if (text.Length > max || text.Any(char.IsControl)) throw new InvalidDataException(field);
        return text;
    }
}
