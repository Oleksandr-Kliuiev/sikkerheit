namespace Sikkerheit.Host.Reports;

/// <summary>Comparisons in snapshots from v19.</summary>
internal static class InsightReportTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        ["ins.week"] = (
            "Sammenlignet med forrige uke",
            "Samanlikna med førre veke",
            "Compared with last week"),
        ["ins.month"] = (
            "Sammenlignet med forrige måned",
            "Samanlikna med førre månad",
            "Compared with last month"),
        ["ins.change"] = (
            "Nye avvik: {now} mot {before} sist. Bekreftede rettelser: {fixed} mot {then} sist.",
            "Nye avvik: {now} mot {before} sist. Stadfesta rettingar: {fixed} mot {then} sist.",
            "New issues: {now} this period, {before} last period. Confirmed fixes: {fixed} this period, {then} last period."),
        ["ins.none"] = (
            "Vi mangler sammenlignbare tall for forrige periode.",
            "Vi manglar tal vi kan samanlikne med frå førre periode.",
            "No comparable figures are available for the previous period."),
        ["ins.open"] = (
            "Åpne avvik ved månedsslutt",
            "Opne avvik ved månadsslutt",
            "Open issues at month end"),
        ["ins.scope"] = (
            "Tallene viser situasjonen for 12, 6 og 3 måneder siden og nå. Antall enheter og kontroller kan ha endret seg.",
            "Tala viser situasjonen for 12, 6 og 3 månader sidan og no. Talet på einingar og kontrollar kan ha endra seg.",
            "These figures show the position 12, 6 and 3 months ago and now. The number of devices and checks may have changed."),
        ["ins.limit"] = (
            "ufullstendig eller ukjent dekning",
            "ufullstendig eller ukjend dekning",
            "partial or unknown coverage"),
        ["ins.absent"] = (
            "Mangler tall",
            "Manglar tal",
            "No figures available"),
        ["ins.wait"] = (
            "Vi mangler tall for 3, 6 og 12 måneder siden.",
            "Vi manglar tal for 3, 6 og 12 månader sidan.",
            "No figures are available for 3, 6 or 12 months ago."),
        ["ins.returned"] = (
            "Avvik som kom tilbake i perioden",
            "Avvik som kom tilbake i perioden",
            "Issues that returned this period"),
        ["ins.times"] = (
            "Åpnet igjen: {n}.",
            "Opna igjen: {n}.",
            "Reopened: {n}."),
        ["ins.since"] = (
            "Fortsatt åpne: {n}. Det eldste har vært åpent siden {date}.",
            "Framleis opne: {n}. Det eldste har vore ope sidan {date}.",
            "Still open: {n}. The oldest has been open since {date}."),
        ["ins.ended"] = (
            "Ingen var åpne ved periodens slutt.",
            "Ingen var opne då perioden var slutt.",
            "None were open at the end of the period."),
        ["ins.maintenance"] = (
            "Planlegg vedlikehold",
            "Planlegg vedlikehald",
            "Maintenance to plan"),
        ["ins.disk"] = (
            "Diskvarsel på {n}. Kontroller sikkerhetskopien først. Test disken og planlegg utskifting hvis feilen bekreftes.",
            "Diskvarsel på {n}. Kontroller tryggleikskopien først. Test disken og planlegg utskifting om feilen blir stadfesta.",
            "Drive warning on {n}. Verify the backup first. Test the drive and plan a replacement if the fault is confirmed."),
        ["ins.battery"] = (
            "Lav batterikapasitet på {n}. Sjekk driftstiden og vurder batteribytte.",
            "Låg batterikapasitet på {n}. Sjekk driftstida og vurder å byte batteri.",
            "Low battery capacity on {n}. Check how long the battery lasts and consider replacing it."),
        ["ins.gaps"] = (
            "Hver kontroll telles én gang per enhet, konto eller tjeneste. Utdaterte svar: {stale}. Uavklarte svar: {unknown}. Ingen svar: {missing}.",
            "Kvar kontroll blir talt éin gong per eining, konto eller teneste. Utdaterte svar: {stale}. Uavklarte svar: {unknown}. Ingen svar: {missing}.",
            "Each check counts once per device, account or service. Outdated results: {stale}. Inconclusive results: {unknown}. No response: {missing}."),
    };
}
