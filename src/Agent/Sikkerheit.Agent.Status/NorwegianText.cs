using System.Globalization;

namespace Sikkerheit.Agent.Status;

/// <summary>Bokmål by default; Nynorsk when selected by the Windows display language. No English/Russian fallback.</summary>
public sealed class NorwegianText(bool nynorsk = false)
{
    public CultureInfo Culture { get; } = CultureInfo.GetCultureInfo(nynorsk ? "nn-NO" : "nb-NO");
    public string Pick(string bokmal, string nn) => nynorsk ? nn : bokmal;
    public string Help => Pick("Hjelp", "Hjelp");
    public string Scope => Pick("Hva kontrolleres?", "Kva blir kontrollert?");
    public string Open => Pick("Åpne Sikkerheit", "Opne Sikkerheit");
    public string Exit => Pick("Avslutt brukergrensesnittet", "Avslutt brukargrensesnittet");
    public string Close => Pick("Skjul kortet", "Gøym kortet");
    public string Back => Pick("Tilbake", "Tilbake");
    public string StatusLabel => "Status";
    public string ScopeIntro => Pick("Tekniske opplysninger om arbeidsmaskinen. Organisasjonen velger kontrollene.", "Tekniske opplysningar om arbeidsmaskina. Organisasjonen vel kontrollane.");
    public string ScopeNote => Pick("Denne oversikten beskriver hvilke opplysninger som samles inn.", "Dette oversynet skildrar kva opplysningar som blir samla inn.");
    public string DiagnosticHeading => Pick("Opplysninger til IT-støtten", "Opplysningar til IT-støtta");
    public string DiagnosticIntro => Pick("Versjon og kort driftsstatus for denne datamaskinen.", "Versjon og kort driftsstatus for denne datamaskina.");
    public IReadOnlyList<(string Title, string Description)> ScopeGroups => [
        (Pick("Windows og oppdateringer", "Windows og oppdateringar"), Pick("OS-versjon, oppdateringsnivå og behov for omstart.", "OS-versjon, oppdateringsnivå og behov for omstart.")),
        (Pick("Beskyttelse", "Vern"), Pick("Status for antivirus, brannmur og diskkryptering.", "Status for antivirus, brannmur og diskkryptering.")),
        (Pick("Sikkerhetsinnstillinger", "Tryggleiksinnstillingar"), Pick("Tekniske innstillinger for tilgang og enhetsbeskyttelse.", "Tekniske innstillingar for tilgang og einingsvern.")),
        (Pick("Installerte programmer", "Installerte program"), Pick("Programnavn og versjoner for aktualitetskontroll.", "Programnamn og versjonar for aktualitetskontroll."))];
    public string Contact => Pick("Siste kontakt med serveren", "Siste kontakt med tenaren");
    public string Collection => Pick("Siste innsamling", "Siste innsamling");
    public string Unknown => Pick("Ingen bekreftede opplysninger", "Ingen stadfesta opplysningar");
    public string ScopeText => Pick(
        "Agenten samler tekniske opplysninger om Windows, oppdateringer, sikkerhetsinnstillinger og installerte programmer. Organisasjonen bestemmer hvilke kontroller som er aktive.",
        "Agenten samlar tekniske opplysningar om Windows, oppdateringar, tryggleiksinnstillingar og installerte program. Organisasjonen bestemmer kva kontrollar som er aktive.");
    public string AssessmentNote => Pick("Dette er agentens driftsstatus. IT-støtten vurderer resultatene av kontrollene.",
        "Dette er driftsstatusen til agenten. IT-støtta vurderer resultata av kontrollane.");
    public string ExitNote => Pick("Avslutning av grensesnittet endrer ikke tjenestens tilstand.", "Avslutting av grensesnittet endrar ikkje tilstanden til tenesta.");
    public string HelpText => Pick("Kontakt IT-støtten på vanlig måte. Se gjennom opplysningene før du deler dem.",
        "Kontakt IT-støtta på vanleg måte. Sjå gjennom opplysningane før du deler dei.");
    public string ShowDiagnostic => Pick("Vis tekst til IT-støtten", "Vis tekst til IT-støtta");
    public string Copy => Pick("Kopier teksten", "Kopier teksten");
    public string Copied => Pick("Teksten er kopiert. Send den selv til IT-støtten.", "Teksten er kopiert. Send han sjølv til IT-støtta.");
    public string CopyFailed => Pick("Kunne ikke kopiere. Merk teksten og trykk Ctrl+C.", "Kunne ikkje kopiere. Merk teksten og trykk Ctrl+C.");
    public string CopyAttempt => Pick("Prøv å lime inn. Hvis teksten mangler, merk den og trykk Ctrl+C.",
        "Prøv å lime inn. Viss teksten manglar, merk han og trykk Ctrl+C.");
    public string Updated(DateTimeOffset? time) => time is null ? Unknown : Pick("Oppdatert ", "Oppdatert ") + Time(time);
    public string Time(DateTimeOffset? time) => time?.ToLocalTime().ToString("dd.MM.yyyy HH:mm", Culture) ?? Unknown;

    public StatusView Present(LocalAgentStatus? status, ServicePresence service, DateTimeOffset now)
    {
        StatusView View(string nbTitle, string nnTitle, string nb, string nn, StatusTone tone, bool fresh) =>
            new(Pick(nbTitle, nnTitle), Pick(nb, nn), tone, fresh, fresh ? status : null);
        var fresh = status is not null && now - status.PublishedAt <= LocalAgentStatus.MaximumAge && status.PublishedAt <= now.AddSeconds(30);
        if (service == ServicePresence.Missing)
            return View("Agenten er ikke installert", "Agenten er ikkje installert", "Kontakt IT-støtten for å koble til datamaskinen.", "Kontakt IT-støtta for å kople til datamaskina.", StatusTone.Neutral, false);
        if (service == ServicePresence.Stopped)
            return View("Tjenesten er stoppet", "Tenesta er stoppa", "Nye kontroller utføres ikke. Kontakt IT-støtten.", "Nye kontrollar blir ikkje utførte. Kontakt IT-støtta.", StatusTone.Error, fresh);
        if (service is ServicePresence.Unknown or ServicePresence.Transitioning || !fresh || !status!.ServiceRunning)
            return View("Status er ikke bekreftet", "Status er ikkje stadfesta", "Opplysningene er utilgjengelige eller utdaterte. Agentens nåværende tilstand er ukjent.", "Opplysningane er utilgjengelege eller utdaterte. Tilstanden til agenten er ukjend.", StatusTone.Neutral, false);
        if (status.State is "unenrolled" or "enrollmentblocked")
            return View("Venter på tilkobling", "Ventar på tilkopling", "IT-støtten må koble datamaskinen til tjenesten.", "IT-støtta må kople datamaskina til tenesta.", StatusTone.Neutral, true);
        if (status.State != "active")
            return status.State switch
            {
                "revoked" => View("Tilkoblingen er tilbakekalt", "Tilkoplinga er tilbakekalla", "Agenten har stanset innsamlingen. Kontakt IT-støtten.", "Agenten har stansa innsamlinga. Kontakt IT-støtta.", StatusTone.Warning, true),
                "suspended" => View("Tjenesten er satt på pause", "Tenesta er sett på pause", "Organisasjonen har satt tjenesten på pause. Kontakt IT-støtten ved spørsmål.", "Organisasjonen har sett tenesta på pause. Kontakt IT-støtta ved spørsmål.", StatusTone.Neutral, true),
                "versionblocked" => View("Agenten må oppdateres", "Agenten må oppdaterast", "IT-støtten må oppdatere agenten før normal drift kan fortsette.", "IT-støtta må oppdatere agenten før normal drift kan halde fram.", StatusTone.Warning, true),
                "configurationrejected" => View("Innstillingene må kontrolleres", "Innstillingane må kontrollerast", "IT-støtten må kontrollere innstillingene agenten har mottatt.", "IT-støtta må kontrollere innstillingane agenten har motteke.", StatusTone.Warning, true),
                "deliveryblocked" => View("Levering av data må kontrolleres", "Levering av data må kontrollerast", "Serveren har ikke bekreftet mottak av data. Agenten prøver igjen etter gjeldende ventetid. Kontakt IT-støtten.", "Tenaren har ikkje stadfesta mottak av data. Agenten prøver igjen etter gjeldande ventetid. Kontakt IT-støtta.", StatusTone.Warning, true),
                "runtimeerror" => View("Agenten trenger oppfølging", "Agenten treng oppfølging", "En arbeidsoperasjon mislyktes. Kontakt IT-støtten hvis dette vedvarer.", "Ein arbeidsoperasjon var mislukka. Kontakt IT-støtta dersom dette held fram.", StatusTone.Warning, true),
                _ => View("Tilkoblingen må kontrolleres", "Tilkoplinga må kontrollerast", "IT-støtten må kontrollere registreringen av denne datamaskinen.", "IT-støtta må kontrollere registreringa av denne datamaskina.", StatusTone.Warning, true),
            };
        if (status.Connection == "retrying")
            return View("Venter på serveren", "Ventar på tenaren", "Siste forespørsel mislyktes. Agenten prøver igjen etter gjeldende ventetid.", "Siste førespurnad var mislukka. Agenten prøver igjen etter gjeldande ventetid.", StatusTone.Warning, true);
        if (status.Scanning)
            return View("Kontroll pågår", "Kontroll går føre seg", "Agenten samler tekniske opplysninger. Du kan fortsette å arbeide.", "Agenten samlar tekniske opplysningar. Du kan halde fram med arbeidet.", StatusTone.Positive, true);
        return View("Agenten kjører", "Agenten køyrer", status.Connection == "available" ? "Kontroller utføres etter planen. Siste forespørsel til serveren lyktes." : "Tjenesten kjører. Kontakt med serveren er ennå ikke bekreftet.",
            status.Connection == "available" ? "Kontrollar blir utførte etter planen. Siste førespurnad til tenaren lukkast." : "Tenesta køyrer. Kontakt med tenaren er enno ikkje stadfesta.",
            status.Connection == "available" ? StatusTone.Positive : StatusTone.Neutral, true);
    }

    public string Diagnostic(StatusView view)
    {
        var status = view.Snapshot;
        var stage = status?.Stage switch
        {
            "collection" => Pick("innsamling", "innsamling"),
            "assembly" => Pick("klargjøring", "klargjering"),
            "storage" => Pick("lokal lagring", "lokal lagring"),
            "delivery" => Pick("levering", "levering"),
            "connection" => Pick("tilkobling", "tilkopling"),
            _ => null,
        };
        var lines = new List<string>
        {
            "Sikkerheit", view.Title, $"Agentversjon: {status?.AgentVersion ?? Unknown}",
            $"{Contact}: {Time(status?.LastCheckInAt)}",
            $"{Pick("Siste forsøk på innsamling", "Siste forsøk på innsamling")}: {Time(status?.LastScanAttemptAt)}",
            $"{Pick("Siste klargjorte resultat", "Siste klargjorde resultat")}: {Time(status?.LastScanAt)}",
            $"{Pick("Siste mottaksbekreftelse", "Siste mottaksstadfesting")}: {Time(status?.LastReceiptAt)}",
        };
        if (stage is not null) lines.Add($"{Pick("Feil ved", "Feil ved")} {stage}");
        if (status is { ServiceRunning: true, RetryAt: { } retry } && view.Tone != StatusTone.Error)
            lines.Add($"{Pick("Nytt forsøk tidligst", "Nytt forsøk tidlegast")}: {Time(retry)}");
        lines.Add(Updated(status?.PublishedAt));
        return string.Join("\r\n", lines);
    }
}
