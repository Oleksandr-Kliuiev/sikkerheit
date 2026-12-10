namespace Sikkerheit.Host.Assessment;

internal static class ServiceTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["TLS-001"] = ("Tillit til tjenestesertifikatet", "Tillit til tenestesertifikatet", "Service certificate trust"),
        ["TLS-002"] = ("Vertsnavn i tjenestesertifikatet", "Vertsnamn i tenestesertifikatet", "Service certificate hostname"),
        ["TLS-003"] = ("Utløp av tjenestesertifikatet", "Utløp av tenestesertifikatet", "Service certificate expiry"),
        ["TLS-004"] = ("TLS-protokoller for tjenesten", "TLS-protokollar for tenesta", "Service TLS protocols"),
        ["TLS-005"] = ("Svake TLS-chiffere i testet utvalg", "Svake TLS-chiffer i testa utval", "Weak TLS ciphers in the tested set"),
        ["SSH-001"] = ("Svake SSH-algoritmer", "Svake SSH-algoritmar", "Weak SSH algorithms"),
        ["WEB-001"] = ("Offentlig katalogindeks", "Offentleg katalogindeks", "Public directory index"),
        ["WEB-002"] = ("Eksponert Git HEAD", "Eksponert Git HEAD", "Exposed Git HEAD"),
        ["WEB-003"] = ("Offentlig containerregisterkatalog", "Offentleg containerregisterkatalog", "Public container registry catalog"),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["TLS-001"] = ("Kontroller sertifikatkjeden og hvilke rotsertifikater tjenesten skal stole på. Installer riktig full kjede og test klientene etter en avtalt endring.",
            "Kontroller sertifikatkjeda og kva rotsertifikat tenesta skal stole på. Installer rett full kjede og test klientane etter ei avtalt endring.",
            "Review the certificate chain and intended trust roots. Install the correct full chain and test clients after an agreed change."),
        ["TLS-002"] = ("Kontroller tjenestens godkjente navn mot sertifikatets navn og SNI-konfigurasjonen.",
            "Kontroller det godkjende namnet til tenesta mot sertifikatnamna og SNI-oppsettet.",
            "Check the approved service hostname against the certificate names and SNI configuration."),
        ["TLS-003"] = ("Forny sertifikatet før policygrensen og bekreft automatisk fornyelse og det faktiske sertifikatet som tjenesten leverer.",
            "Forny sertifikatet før policygrensa og stadfest automatisk fornying og det faktiske sertifikatet som tenesta leverer.",
            "Renew the certificate before the policy threshold and verify renewal automation and the certificate actually served."),
        ["TLS-004"] = ("Gjennomgå klientbehov, slå av TLS1.0/1.1 og behold TLS1.2 eller1.3 etter en avtalt kompatibilitetstest.",
            "Gå gjennom klientbehov, slå av TLS1.0/1.1 og hald ved lag TLS1.2 eller1.3 etter ein avtalt kompatibilitetstest.",
            "Review client requirements, disable TLS1.0/1.1 and retain TLS1.2 or1.3 after an agreed compatibility test."),
        ["TLS-005"] = ("Gjennomgå påviste svake chiffere mot klientbehovene. Bekreft utelatte funksjoner separat; dette er bare det kvalifiserte testutvalget.",
            "Gå gjennom påviste svake chiffer mot klientbehova. Stadfest utelatne funksjonar separat; dette er berre det kvalifiserte testutvalet.",
            "Review detected weak ciphers against client requirements. Verify omitted capabilities separately; this covers only the qualified tested set."),
        ["SSH-001"] = ("Gjennomgå serverens tilbudte SSH-algoritmer og planlegg kompatibel innstramming. Nøkkelstørrelse uten algoritmetype er ikke en selvstendig styrkevurdering.",
            "Gå gjennom SSH-algoritmane serveren tilbyr, og planlegg kompatibel innstramming. Nøkkelstorleik utan algoritmetype er ikkje ei sjølvstendig styrkevurdering.",
            "Review the offered SSH algorithms and plan compatible hardening. Key size without algorithm type is not an independent strength assessment."),
        ["WEB-001"] = ("Bekreft om katalogindeksen på tjenestens rot er tilsiktet. Begrens tilgang eller slå av listing ved behov; andre stier er ikke undersøkt.",
            "Stadfest om katalogindeksen på rota til tenesta er tilsikta. Avgrens tilgang eller slå av listing ved behov; andre stiar er ikkje undersøkte.",
            "Confirm whether the directory index at the service root is intentional. Restrict access or disable listing as appropriate; other paths were not explored."),
        ["WEB-002"] = ("Fjern Git-metadata fra publisert innhold og begrens tilgang til .git. Undersøk mulig tidligere eksponering separat; ingen repository eller credentials er lastet ned her.",
            "Fjern Git-metadata frå publisert innhald og avgrens tilgang til .git. Undersøk mogleg tidlegare eksponering separat; ingen repository eller credentials er lasta ned her.",
            "Remove Git metadata from published content and restrict .git access. Investigate possible earlier exposure separately; no repository or credentials were downloaded here."),
        ["WEB-003"] = ("Bekreft om registerkatalogen skal være offentlig. Krev avtalt autentisering eller nettverksbegrensning og undersøk tidligere tilgang separat.",
            "Stadfest om registerkatalogen skal vere offentleg. Krev avtalt autentisering eller nettverksavgrensing og undersøk tidlegare tilgang separat.",
            "Confirm whether the registry catalog should be public. Require agreed authentication or network restrictions and investigate previous access separately."),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["service.pass"] = ("Den målte delen av tjenesten oppfyller denne kontrollens policy.", "Den målte delen av tenesta oppfyller policyen for denne kontrollen.", "The measured part of the service meets this control's policy."),
        ["service.stale"] = ("Tjenesteresultatet er utdatert eller har et ugyldig tidspunkt.", "Tenesteresultatet er utdatert eller har eit ugyldig tidspunkt.", "The service result is stale or has an invalid timestamp."),
        ["service.unavailable"] = ("Kontrollen ble ikke fullført; tidligere funn er ikke bekreftet rettet.", "Kontrollen vart ikkje fullført; tidlegare funn er ikkje stadfesta retta.", "The check did not complete; previous findings are not confirmed fixed."),
        ["service.unverified_source"] = ("Manuelt importerte fakta har ubekreftet opphav og gir ingen automatisk sikkerhetsvurdering.", "Manuelt importerte fakta har ustadfesta opphav og gjev inga automatisk tryggleiksvurdering.", "Operator-provided facts have unverified provenance and do not produce an automatic security assessment."),
        ["service.incomplete"] = ("Tilgjengelige fakta er utilstrekkelige for denne vurderingen.", "Tilgjengelege fakta er utilstrekkelege for denne vurderinga.", "The available facts are insufficient for this assessment."),
        ["service.scope_changed"] = ("Resultatet gjelder et annet scope eller en annen profil enn det sist bekreftede avviket. Retting er ikke bekreftet.", "Resultatet gjeld eit anna scope eller ein annan profil enn det sist stadfesta avviket. Retting er ikkje stadfesta.", "The result uses a different scope or profile from the last confirmed failure. A fix is not confirmed."),
        ["service.positive_only"] = ("Dette Nuclei-utvalget bekrefter bare positive innholdsfunn. Fravær av treff eller bare versjonsinformasjon bekrefter ikke sikkerhet eller retting.", "Dette Nuclei-utvalet stadfestar berre positive innhaldsfunn. Fråvær av treff eller berre versjonsinformasjon stadfestar ikkje tryggleik eller retting.", "This Nuclei set confirms only positive content findings. No match or version-only information does not confirm safety or a fix."),
        ["service.web_inconclusive"] = ("Resultatet bekrefter verken eksponering eller retting: bare versjonsinformasjon eller ufullstendige fakta ble målt.", "Resultatet stadfestar verken eksponering eller retting: berre versjonsinformasjon eller ufullstendige fakta vart målte.", "The result confirms neither exposure nor a fix: only version information or incomplete facts were measured."),
        ["service.certificate_trust"] = ("Sertifikatkjeden er ikke betrodd i den kvalifiserte testens trust store.", "Sertifikatkjeda er ikkje tiltrudd i trust store for den kvalifiserte testen.", "The certificate chain is not trusted by the qualified test's trust store."),
        ["service.certificate_hostname"] = ("Sertifikatet passer ikke til det godkjente vertsnavnet.", "Sertifikatet passar ikkje til det godkjende vertsnamnet.", "The certificate does not match the approved hostname."),
        ["service.certificate_expiry"] = ("Sertifikatet er utløpt eller nærmere utløp enn policyen tillater.", "Sertifikatet er utgått eller nærare utløp enn policyen tillèt.", "The certificate has expired or is closer to expiry than the policy permits."),
        ["service.legacy_tls"] = ("Tjenesten aksepterer TLS1.0 eller1.1.", "Tenesta aksepterer TLS1.0 eller1.1.", "The service accepts TLS1.0 or1.1."),
        ["service.modern_tls_missing"] = ("Verken TLS1.2 eller1.3 ble akseptert i testen.", "Verken TLS1.2 eller1.3 vart akseptert i testen.", "Neither TLS1.2 nor1.3 was accepted in the test."),
        ["service.weak_ciphers"] = ("Svake TLS-chiffere ble målt i det kvalifiserte testutvalget.", "Svake TLS-chiffer vart målte i det kvalifiserte testutvalet.", "Weak TLS ciphers were measured in the qualified tested set."),
        ["service.weak_algorithms"] = ("Tilbudte SSH-algoritmer har svakheter i den kvalifiserte kildeklassifiseringen.", "Tilbydde SSH-algoritmar har veikskapar i den kvalifiserte kjeldeklassifiseringa.", "Offered SSH algorithms have weaknesses in the qualified source classification."),
        ["service.exposure"] = ("En innholdsbasert offentlig eksponering ble bekreftet på den godkjente tjenesten. Betydningen må vurderes mot tjenestens formål.", "Ei innhaldsbasert offentleg eksponering vart stadfesta på den godkjende tenesta. Betydninga må vurderast mot føremålet med tenesta.", "A content-based public exposure was confirmed on the approved service. Its significance requires review against the service's purpose."),
    };
}
