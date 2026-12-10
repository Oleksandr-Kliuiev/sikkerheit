namespace Sikkerheit.Host.Reports;

/// <summary>
/// Labels of snapshot v16 (INV-357): one number and one name per check in a report. A «key@16» replaces «key» from v16 on; v9 to v15
/// keep their wording and bytes.
/// </summary>
internal static class OneNumberReportTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        ["paper.v16.accountsOf"] = ("{n} av {total} kontoer", "{n} av {total} kontoar", "{n} of {total} accounts"),
        ["paper.v16.accepted.one"] = ("1 med akseptert risiko", "1 med akseptert risiko", "1 with accepted risk"),
        ["paper.v16.accepted.other"] = ("{n} med akseptert risiko", "{n} med akseptert risiko", "{n} with accepted risk"),
        ["paper.v16.decided.one"] = ("1 med registrert beslutning", "1 med registrert avgjerd", "1 with a recorded decision"),
        ["paper.v16.decided.other"] = ("{n} med registrert beslutning", "{n} med registrert avgjerd", "{n} with a recorded decision"),
        // «Hva vi sjekker»: the issue by the name and the number it has in «Åpne avvik», and a check that is answered in part.
        ["paper.v16.of"] = ("{n} av {what}", "{n} av {what}", "{n} of {what}"),
        ["paper.v16.checks.issue"] = ("{title}: {scope}", "{title}: {scope}", "{title}: {scope}"),
        ["paper.v16.checks.state.partial"] = ("Delvis kontrollert", "Delvis kontrollert", "Partly checked"),
        ["paper.v16.checks.okSome"] = ("{n} av {what} i orden", "{n} av {what} i orden", "{n} of {what} in order"),
        // A decision in the words of the portal.
        ["paper.m.open.accepted@16"] = ("risiko akseptert", "risiko akseptert", "risk accepted"),
        ["paper.m.open.suppressed@16"] = ("vurdert som ikke relevant", "vurdert som ikkje relevant", "assessed as not relevant"),
    };
}
