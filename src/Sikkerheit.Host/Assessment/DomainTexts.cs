namespace Sikkerheit.Host.Assessment;

internal static class DomainTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["DNS-001"] = ("SPF-policy for domene", "SPF-policy for domene", "Domain SPF policy"),
        ["DNS-002"] = ("DMARC-policy for domene", "DMARC-policy for domene", "Domain DMARC policy"),
        ["DNS-003"] = ("MTA-STS-policy", "MTA-STS-policy", "MTA-STS policy"),
        ["DNS-004"] = ("Rapportering av SMTP TLS", "Rapportering av SMTP TLS", "SMTP TLS reporting"),
        ["DNS-005"] = ("Validering av DNSSEC", "Validering av DNSSEC", "DNSSEC validation"),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["DNS-001"] = ("Gjennomgå autoriserte avsendere, include/redirect og IP-områder før en avtalt DNS-endring. Fjern utilsiktet brede tillatelser og velg riktig avslutning. Test legitim e-post; DKIM og levering er ikke testet her.",
            "Gå gjennom autoriserte avsendarar, include/redirect og IP-område før ei avtalt DNS-endring. Fjern utilsikta vide løyve og vel rett avslutning. Test legitim e-post; DKIM og levering er ikkje testa her.",
            "Review authorized senders, include/redirect and IP ranges before an agreed DNS change. Remove unintended broad authorizations and choose the appropriate fallback. Test legitimate mail; DKIM and delivery are not tested here."),
        ["DNS-002"] = ("Gjennomgå avsendere og rapporter før DMARC strammes inn. Kontroller policy, arvede underdomener og eventuell pct for eldre mottakere. En publisert policy bekrefter ikke mottakerens håndtering eller DKIM.",
            "Gå gjennom avsendarar og rapportar før DMARC vert stramma inn. Kontroller policy, arva underdomene og eventuell pct for eldre mottakarar. Ein publisert policy stadfestar ikkje mottakaren si handsaming eller DKIM.",
            "Review senders and reports before tightening DMARC. Check the policy, inherited subdomains and any pct for older receivers. A published policy does not confirm receiver behavior or DKIM."),
        ["DNS-003"] = ("Kontroller TXT, HTTPS-policy, enforce og dekning av de faktiske MX-navnene før en avtalt endring. SMTP-tilkobling og levering er ikke prøvd.",
            "Kontroller TXT, HTTPS-policy, enforce og dekning av dei faktiske MX-namna før ei avtalt endring. SMTP-tilkopling og levering er ikkje prøvd.",
            "Check TXT, the HTTPS policy, enforce mode and coverage of the actual MX names before an agreed change. SMTP connections and delivery were not tested."),
        ["DNS-004"] = ("Kontroller TLS-RPT TXT og godkjente rapportmottakere. En gyldig post bekrefter ikke at rapporter faktisk mottas.",
            "Kontroller TLS-RPT TXT og godkjende rapportmottakarar. Ein gyldig post stadfestar ikkje at rapportar faktisk vert mottekne.",
            "Check the TLS-RPT TXT record and approved reporting destinations. A valid record does not confirm actual report delivery."),
        ["DNS-005"] = ("Bruk en kvalifisert validator for hele DNSSEC-kjeden. Denne adapteren støtter ennå ikke dette; et AD-flagg alene er ikke bevis.",
            "Bruk ein kvalifisert validator for heile DNSSEC-kjeda. Denne adapteren støttar enno ikkje dette; eit AD-flagg åleine er ikkje prov.",
            "Use a qualified validator for the complete DNSSEC chain. This adapter does not support it yet; an AD flag alone is not evidence."),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["domain.pass"] = ("Den kontrollerte konfigurasjonen oppfyller policyen i dette ferske utsnittet. DKIM og faktisk e-postlevering er ikke testet.", "Den kontrollerte konfigurasjonen oppfyller policyen i dette ferske utsnittet. DKIM og faktisk e-postlevering er ikkje testa.", "The checked configuration meets the policy in this fresh snapshot. DKIM and actual mail delivery were not tested."),
        ["domain.stale"] = ("DNS-resultatet er utdatert eller har et ugyldig tidspunkt.", "DNS-resultatet er utdatert eller har eit ugyldig tidspunkt.", "The DNS result is stale or has an invalid timestamp."),
        ["domain.unavailable"] = ("Denne kontrollen ble ikke fullført; tidligere funn er ikke bekreftet rettet.", "Denne kontrollen vart ikkje fullført; tidlegare funn er ikkje stadfesta retta.", "This check did not complete; previous findings are not confirmed fixed."),
        ["domain.unverified_source"] = ("Manuelt importerte opplysninger vises med opphav, men gir ingen automatisk sikkerhetsvurdering.", "Manuelt importerte opplysningar vert viste med opphav, men gjev inga automatisk tryggleiksvurdering.", "Operator-provided facts retain their provenance and do not produce an automatic security assessment."),
        ["domain.incomplete"] = ("Opplysningene er utilstrekkelige til å bekrefte at policyen er oppfylt.", "Opplysningane er utilstrekkelege til å stadfeste at policyen er oppfylt.", "The available facts are insufficient to confirm that the policy is met."),
        ["domain.scope_changed"] = ("Resultatet gjelder et annet scope eller en annen profil enn det sist bekreftede avviket. Funnets retting er ikke bekreftet.", "Resultatet gjeld eit anna scope eller ein annan profil enn det sist stadfesta avviket. Retting av funnet er ikkje stadfesta.", "The result uses a different scope or profile from the last confirmed failure. The finding is not confirmed fixed."),
        ["domain.spf_invalid"] = ("SPF mangler, er ugyldig eller overskrider grensen for DNS-oppslag.", "SPF manglar, er ugyldig eller overskrid grensa for DNS-oppslag.", "SPF is missing, invalid or exceeds the DNS lookup limit."),
        ["domain.spf_fallback"] = ("SPF-avslutningen er svakere enn policyen krever.", "SPF-avslutninga er svakare enn policyen krev.", "The SPF fallback is weaker than the policy requires."),
        ["domain.spf_broad"] = ("Et bekreftet tillatt IP-område er bredere enn policyen tillater.", "Eit stadfesta tillate IP-område er vidare enn policyen tillèt.", "A confirmed authorized IP range is broader than the policy allows."),
        ["domain.dmarc_policy"] = ("DMARC mangler, er ugyldig eller ber om en svakere behandling enn policyen krever.", "DMARC manglar, er ugyldig eller ber om ei svakare handsaming enn policyen krev.", "DMARC is missing, invalid or requests weaker handling than the policy requires."),
        ["domain.dmarc_sampling"] = ("Den eldre pct-verdien i DMARC (andel meldinger policyen gjelder for) er ugyldig eller lavere enn policyen tillater for eldre mottakere.",
            "Den eldre pct-verdien i DMARC (delen av meldingane policyen gjeld for) er ugyldig eller lågare enn policyen tillèt for eldre mottakarar.",
            "The legacy DMARC pct value (share of messages the policy applies to) is invalid or below the policy threshold for older receivers."),
        ["domain.mta_sts"] = ("MTA-STS mangler, er ugyldig, dekker ikke MX eller bruker ikke enforce.", "MTA-STS manglar, er ugyldig, dekkjer ikkje MX eller brukar ikkje enforce.", "MTA-STS is missing, invalid, does not cover MX or is not in enforce mode."),
        ["domain.configuration"] = ("Et bekreftet konfigurasjonsavvik er funnet i denne kontrollen.", "Eit stadfesta konfigurasjonsavvik er funne i denne kontrollen.", "This check found a confirmed configuration failure."),
    };
}
