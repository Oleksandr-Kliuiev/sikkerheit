namespace Sikkerheit.Host.Reports;

/// <summary>
/// Labels of the integration-aware layout (snapshot v7): the sources the client has, PCs without fresh data, empty categories
/// and the technical appendix of the month. Drafts for the approval of texts (question 9 in 08); nynorsk is read by a native
/// speaker before the pilot.
/// </summary>
internal static class MonitoringReportTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        ["sources.title"] = ("Dette følger vi med på", "Dette følgjer vi med på", "What we monitor"),
        ["sources.none"] = ("Ingen datakilder ga data til denne rapporten.", "Ingen datakjelder gav data til denne rapporten.",
            "No data source provided data for this report."),
        ["sources.m365"] = ("Microsoft 365", "Microsoft 365", "Microsoft 365"),
        ["sources.pcs"] = ("PC-er", "PC-ar", "PCs"),
        ["sources.external"] = ("Eksterne kontroller", "Eksterne kontrollar", "External checks"),
        ["sources.state.fresh"] = ("Ferske data", "Ferske data", "Fresh data"),
        ["sources.state.allFresh"] = ("Ferske data fra alle", "Ferske data frå alle", "Fresh data from all"),
        ["sources.state.stale"] = ("Mangler ferske data", "Manglar ferske data", "No fresh data"),
        ["sources.state.silent"] = ("{n} uten ferske data", "{n} utan ferske data", "{n} without fresh data"),
        ["sources.noCollection"] = ("Ingen fullført innsamling ennå", "Inga fullført innsamling enno", "No completed collection yet"),
        ["sources.accounts"] = ("Brukerkontoer kontrollert", "Brukarkontoar kontrollerte", "User accounts checked"),
        ["sources.admins"] = ("Med administratorrolle", "Med administratorrolle", "With an administrator role"),
        ["sources.registered"] = ("Registrerte PC-er", "Registrerte PC-ar", "Registered PCs"),
        ["sources.freshCount"] = ("Med ferske data ved periodens slutt", "Med ferske data ved slutten av perioden",
            "With fresh data at the end of the period"),
        ["sources.of"] = ("av", "av", "of"),
        ["sources.freshRule"] = (
            "Ferske data betyr at PC-en har sendt data de siste {hours} timene før periodens slutt. For en PC uten ferske data kan vi ikke si om den er oppdatert og beskyttet.",
            "Ferske data tyder at PC-en har sendt data dei siste {hours} timane før slutten av perioden. For ein PC utan ferske data kan vi ikkje seie om han er oppdatert og verna.",
            "Fresh data means the PC sent data in the last {hours} hours before the end of the period. For a PC without fresh data we cannot tell whether it is up to date and protected."),
        ["sources.withoutFresh"] = ("Uten ferske data", "Utan ferske data", "Without fresh data"),
        ["sources.lastData"] = ("siste data", "siste data", "last data"),
        ["sources.noDataYet"] = ("har ikke sendt data ennå", "har ikkje sendt data enno", "has not sent data yet"),
        ["sources.registeredOn"] = ("registrert", "registrert", "registered"),
        ["sources.dormant"] = ("ingen kontakt de siste 14 dagene", "ingen kontakt dei siste 14 dagane", "no contact in the last 14 days"),
        ["sources.domains"] = ("Domener", "Domene", "Domains"),
        ["sources.services"] = ("Tjenester", "Tenester", "Services"),
        ["sources.notMonitored"] = ("Ikke en del av overvåkingen", "Ikkje ein del av overvakinga", "Not monitored"),
        ["sources.out.m365"] = ("Microsoft 365", "Microsoft 365", "Microsoft 365"),
        ["sources.out.pcs"] = ("PC-er (Windows og Mac)", "PC-ar (Windows og Mac)", "PCs (Windows and Mac)"),
        ["sources.out.windows"] = ("Windows-PC-er", "Windows-PC-ar", "Windows PCs"),
        ["sources.out.mac"] = ("Mac-maskiner", "Mac-maskiner", "Macs"),
        ["sources.m365.staleNote"] = ("Siste innsamling er eldre enn {hours} timer ved periodens slutt.",
            "Siste innsamling er eldre enn {hours} timar ved slutten av perioden.",
            "The last collection is more than {hours} hours old at the end of the period."),
        ["summary.note"] = (
            "Dekning viser hvor stor andel av de obligatoriske kontrollpunktene som har ferskt resultat, og samsvar viser hvor stor andel av disse resultatene som besto.",
            "Dekning viser kor stor del av dei obligatoriske kontrollpunkta som har ferskt resultat, og samsvar viser kor stor del av desse resultata som bestod.",
            "Coverage is the share of required check points with a fresh result, and compliance is the share of those results that passed."),
        ["executive.silentPcs"] = ("PC-er uten ferske data ved periodens slutt: {n} av {total}. Se «Dette følger vi med på».",
            "PC-ar utan ferske data ved slutten av perioden: {n} av {total}. Sjå «Dette følgjer vi med på».",
            "PCs without fresh data at the end of the period: {n} of {total}. See “What we monitor”."),
        ["executive.m365Stale"] = (
            "Microsoft 365 har ingen fersk innsamling ved periodens slutt, så resultatene derfra kan være utdaterte.",
            "Microsoft 365 har inga fersk innsamling ved slutten av perioden, så resultata derifrå kan vere utdaterte.",
            "Microsoft 365 has no fresh collection at the end of the period, so its results may be out of date."),
        ["empty.none"] = ("Ingen oppføringer", "Ingen oppføringar", "No entries"),
        ["runsM365"] = ("Innsamlinger fra Microsoft 365 i perioden", "Innsamlingar frå Microsoft 365 i perioden",
            "Microsoft 365 collections in the period"),
        ["countDormant"] = ("PC-er uten kontakt på 14 dager (utenfor dekningen)", "PC-ar utan kontakt på 14 dagar (utanfor dekninga)",
            "PCs without contact for 14 days (outside coverage)"),
        ["countNoPresence"] = ("PC-er uten kontakt i perioden (utenfor dekningen i perioden)",
            "PC-ar utan kontakt i perioden (utanfor dekninga i perioden)", "PCs without contact in the period (outside period coverage)"),
        ["appendix.title"] = ("Teknisk vedlegg", "Teknisk vedlegg", "Technical appendix"),
        ["devices.title"] = ("PC-er ved periodens slutt", "PC-ar ved slutten av perioden", "PCs at the end of the period"),
        ["col.platform"] = ("Plattform", "Plattform", "Platform"),
        ["col.lastData"] = ("Siste data", "Siste data", "Last data"),
        ["deviceState.fresh"] = ("Ferske data", "Ferske data", "Fresh data"),
        ["deviceState.stale"] = ("Ikke ferske data", "Ikkje ferske data", "Not fresh"),
        ["deviceState.dormant"] = ("Ingen kontakt på 14 dager", "Ingen kontakt på 14 dagar", "No contact for 14 days"),
        ["deviceState.none"] = ("Ingen data ennå", "Ingen data enno", "No data yet"),
        ["platform.windows"] = ("Windows", "Windows", "Windows"),
        ["platform.macos"] = ("macOS", "macOS", "macOS"),
        ["platform.linux"] = ("Linux", "Linux", "Linux"),
        ["source.kev"] = ("CISA-katalogen over kjente utnyttede sårbarheter (KEV)", "CISA-katalogen over kjende utnytta sårbarheiter (KEV)",
            "CISA Known Exploited Vulnerabilities catalog (KEV)"),
    };
}
