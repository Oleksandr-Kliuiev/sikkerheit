using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// What a report calls a check and a finding. From snapshot v9 a check has one name, the portal's (<see cref="CheckNames"/>),
/// and a finding its current title. An older snapshot is rendered with the titles it was delivered with, byte for byte.
/// </summary>
internal static class ReportNames
{
    /// <summary>The first snapshot version with one name per check.</summary>
    public const int OneNameVersion = 9;

    /// <summary>Finding titles and recommendations as delivered before v9, where the text has changed since.</summary>
    private static readonly Dictionary<string, (string Nb, string Nn, string En)> DeliveredTitles = new(StringComparer.Ordinal)
    {
        ["SYS-006"] = ("Bekreftet gjenoppretting", "Stadfesta gjenoppretting", "Verified restore testing"),
        ["WIN-019"] = ("Påkrevd sikkerhetsrevisjon er ikke aktiv", "Påkravd tryggingsrevisjon er ikkje aktiv", "Required security auditing is not active"),
    };

    private static readonly Dictionary<string, (string Nb, string Nn, string En)> DeliveredRecommendations = new(StringComparer.Ordinal)
    {
        ["WIN-019"] = ("Aktiver påkrevde underkategorier for sikkerhetsrevisjon.", "Aktiver påkravde underkategoriar for tryggingsrevisjon.", "Enable the required security audit subcategories."),
    };

    public static bool OneName(int snapshotVersion) => snapshotVersion >= OneNameVersion;

    public static string Finding(string checkId, string language, int snapshotVersion) =>
        !OneName(snapshotVersion) && DeliveredTitles.TryGetValue(checkId, out var title) ? Pick(title, language) : Texts.Title(checkId, language);

    public static string Recommendation(string checkId, string language, int snapshotVersion) =>
        !OneName(snapshotVersion) && DeliveredRecommendations.TryGetValue(checkId, out var text) ? Pick(text, language) : Texts.Recommendation(checkId, language);

    private static string Pick((string Nb, string Nn, string En) text, string language) =>
        language switch { "nn" => text.Nn, "en" => text.En, _ => text.Nb };
}
