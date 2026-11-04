namespace Sikkerheit.Host.Reports;

/// <summary>Texts of the revision report in nb, nn and en; nn is read by a native speaker before the first report (decision 9).</summary>
public static class RevisionReportTexts
{
    private static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        ["title"] = ("IT-sikkerhetsrevisjon for {org}", "IT-tryggleiksrevisjon for {org}", "IT security revision for {org}"),
        ["draft"] = ("Utkast – ikke sendt til kunden. Tallene kan endre seg til revisjonen er fullført.",
            "Utkast – ikkje sendt til kunden. Tala kan endre seg til revisjonen er fullført.",
            "Draft – not sent to the customer. The figures may change until the revision is completed."),
        ["done"] = ("Utført", "Utført", "Carried out"),
        ["by"] = ("Utført av", "Utført av", "Carried out by"),
        ["number"] = ("Revisjonsnummer", "Revisjonsnummer", "Revision number"),
        ["period"] = ("Periode", "Periode", "Period"),
        ["checked"] = ("Kontrollert i perioden", "Kontrollert i perioden", "Checked during the period"),
        ["checkedLead"] = ("Sikkerheit følger med på disse kontrollene hele tiden. Tallene gjelder siste dag i perioden.",
            "Sikkerheit følgjer med på desse kontrollane heile tida. Tala gjeld siste dag i perioden.",
            "Sikkerheit watches these controls all the time. The figures are for the last day of the period."),
        ["control"] = ("Kontroll", "Kontroll", "Control"),
        ["ok"] = ("I orden", "I orden", "In order"),
        ["problem"] = ("Problem", "Problem", "Issue"),
        ["notMeasured"] = ("Ikke målt", "Ikkje målt", "Not measured"),
        ["trend"] = ("Siden forrige revisjon", "Sidan førre revisjon", "Since the last revision"),
        ["trendUp"] = ("opp fra {from} %", "opp frå {from} %", "up from {from} %"),
        ["trendDown"] = ("ned fra {from} %", "ned frå {from} %", "down from {from} %"),
        ["trendSame"] = ("samme som sist", "same som sist", "same as last time"),
        ["trendNone"] = ("–", "–", "–"),
        ["share"] = ("{ok} av {all} ({percent} %)", "{ok} av {all} ({percent} %)", "{ok} of {all} ({percent} %)"),
        ["manualNote"] = ("Tallene fra forrige revisjon er hentet fra det tidligere regnearket. Der ble oppdateringer målt etter om patchejobben i Atera lyktes, nå måles om oppdateringene faktisk er installert.",
            "Tala frå førre revisjon er henta frå det tidlegare reknearket. Der vart oppdateringar målte etter om patchejobben i Atera lukkast, no blir det målt om oppdateringane faktisk er installerte.",
            "The figures of the last revision come from the earlier spreadsheet. There, updates were measured by whether the Atera patch job succeeded; now they are measured by whether the updates are actually installed."),
        ["notMeasuredNote"] = ("«Ikke målt» betyr at det mangler ferske eller fullstendige data, ikke at alt er i orden.",
            "«Ikkje målt» tyder at det manglar ferske eller fullstendige data, ikkje at alt er i orden.",
            "“Not measured” means fresh or complete data are missing, not that everything is in order."),
        ["backups"] = ("Sikkerhetskopi", "Tryggingskopi", "Backups"),
        ["backupsLine"] = ("{ok} av {all} jobber tok kopi i orden ({failed} med problem, {unknown} ikke målt).",
            "{ok} av {all} jobbar tok kopi i orden ({failed} med problem, {unknown} ikkje målt).",
            "{ok} of {all} jobs backed up in order ({failed} with issues, {unknown} not measured)."),
        ["restoreTested"] = ("Siste test av gjenoppretting: {date}.", "Siste test av gjenoppretting: {date}.", "Last restore test: {date}."),
        ["restoreNone"] = ("Ingen test av gjenoppretting er registrert.", "Ingen test av gjenoppretting er registrert.", "No restore test is recorded."),
        ["directory"] = ("Brukere og maskiner i Active Directory", "Brukarar og maskiner i Active Directory", "Users and computers in Active Directory"),
        ["directoryLine"] = ("{users} aktive brukere, {staleUsers} av dem uten pålogging på {days} dager; {computers} aktive maskiner, {staleComputers} av dem uten pålogging; {admins} domeneadministratorer.",
            "{users} aktive brukarar, {staleUsers} av dei utan pålogging på {days} dagar; {computers} aktive maskiner, {staleComputers} av dei utan pålogging; {admins} domeneadministratorar.",
            "{users} active users, {staleUsers} of them without a sign-in for {days} days; {computers} active computers, {staleComputers} of them without a sign-in; {admins} domain administrators."),
        ["directoryPartial"] = ("Dataene fra domenekontrolleren er ufullstendige.", "Dataa frå domenekontrollaren er ufullstendige.", "The data from the domain controller is incomplete."),
        ["work"] = ("Utført arbeid", "Utført arbeid", "Work carried out"),
        ["checklist"] = ("Sjekkliste", "Sjekkliste", "Checklist"),
        ["devices"] = ("Nettverksutstyr og servere", "Nettverksutstyr og tenarar", "Network equipment and servers"),
        ["device.name"] = ("Utstyr", "Utstyr", "Equipment"),
        ["device.version"] = ("Versjon", "Versjon", "Version"),
        ["device.action"] = ("Tiltak", "Tiltak", "Action"),
        ["note"] = ("Merknad", "Merknad", "Note"),
        ["recommendations"] = ("Forslag til forbedringer neste revisjon", "Forslag til forbetringar neste revisjon",
            "Suggested improvements for the next revision"),
        ["closed"] = ("Gjennomført siden forrige revisjon", "Gjennomført sidan førre revisjon", "Completed since the last revision"),
        ["none"] = ("Ingen.", "Ingen.", "None."),
        ["rec.open"] = ("Åpen", "Open", "Open"),
        ["rec.in_progress"] = ("Pågår", "Pågår", "In progress"),
        ["rec.done"] = ("Gjennomført", "Gjennomført", "Done"),
        ["rec.dropped"] = ("Ikke aktuelt", "Ikkje aktuelt", "Dropped"),
        ["status.ok"] = ("I orden", "I orden", "In order"),
        ["status.attention"] = ("Trenger oppfølging", "Treng oppfølging", "Needs follow-up"),
        ["status.not_checked"] = ("Ikke kontrollert", "Ikkje kontrollert", "Not checked"),
        ["status.not_applicable"] = ("Ikke aktuelt", "Ikkje aktuelt", "Not applicable"),
        ["action.checked"] = ("Kontrollert", "Kontrollert", "Checked"),
        ["action.updated"] = ("Oppdatert", "Oppdatert", "Updated"),
        ["action.not_updated"] = ("Ikke oppdatert", "Ikkje oppdatert", "Not updated"),
        ["action.not_possible"] = ("Oppdatering ikke mulig", "Oppdatering ikkje mogleg", "Update not possible"),
        ["item.network"] = ("Brannmur og svitsjer", "Brannmur og svitsjar", "Firewall and switches"),
        ["item.wifi"] = ("Trådløst nett", "Trådlaust nett", "Wireless network"),
        ["item.nas"] = ("NAS", "NAS", "NAS"),
        ["item.ups"] = ("UPS", "UPS", "UPS"),
        ["item.servers"] = ("Servere (BIOS, iDRAC m.m.)", "Tenarar (BIOS, iDRAC m.m.)", "Servers (BIOS, iDRAC etc.)"),
        ["item.vpn"] = ("VPN", "VPN", "VPN"),
        ["item.ad_review"] = ("Brukere og maskiner i Active Directory", "Brukarar og maskiner i Active Directory", "Users and computers in Active Directory"),
        ["item.m365_review"] = ("Microsoft 365", "Microsoft 365", "Microsoft 365"),
        ["item.restore_test"] = ("Test av gjenoppretting", "Test av gjenoppretting", "Restore test"),
        ["item.response_plan"] = ("Responsplan", "Responsplan", "Incident response plan"),
        ["item.segmentation"] = ("Segmentering av nettverket", "Segmentering av nettverket", "Network segmentation"),
        ["item.server_room"] = ("Serverrom", "Serverrom", "Server room"),
        ["item.m365_backup"] = ("Sikkerhetskopi av Microsoft 365", "Tryggingskopi av Microsoft 365", "Microsoft 365 backup"),
        ["kind.switch"] = ("Svitsj", "Svitsj", "Switch"), ["kind.router"] = ("Ruter", "Ruter", "Router"),
        ["kind.firewall"] = ("Brannmur", "Brannmur", "Firewall"), ["kind.wifi"] = ("Trådløst", "Trådlaust", "Wireless"),
        ["kind.nas"] = ("NAS", "NAS", "NAS"), ["kind.ups"] = ("UPS", "UPS", "UPS"), ["kind.server"] = ("Server", "Tenar", "Server"),
        ["kind.vpn"] = ("VPN", "VPN", "VPN"), ["kind.other"] = ("Annet", "Anna", "Other"),
    };

    public static IEnumerable<string> Keys => Labels.Keys;

    public static string Get(string key, string language, params (string Name, string Value)[] values)
    {
        var (nb, nn, en) = Labels[key];
        var text = language switch { "nn" => nn, "en" => en, _ => nb };
        foreach (var (name, value) in values) text = text.Replace("{" + name + "}", value, StringComparison.Ordinal);
        return text;
    }
}
