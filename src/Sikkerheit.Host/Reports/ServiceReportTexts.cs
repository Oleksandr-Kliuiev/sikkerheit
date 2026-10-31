namespace Sikkerheit.Host.Reports;

internal static class ServiceReportTexts
{
    internal static IEnumerable<KeyValuePair<string, (string Nb, string Nn, string En)>> Labels()
    {
        var labels = new Dictionary<string, (string Nb, string Nn, string En)>
        {
            ["serviceChecks"] = ("Eksterne tjenestekontroller", "Eksterne tenestekontrollar", "External service checks"),
            ["service.assessments"] = ("Vurderte tjenestekontroller", "Vurderte tenestekontrollar", "Assessed service checks"),
            ["service.boundary"] = ("Resultatene gjelder godkjente endepunkter og det målte utvalget. Nuclei bekrefter bare positive eksponeringer; fravær av treff bekrefter ikke retting.",
                "Resultata gjeld godkjende endepunkt og det målte utvalet. Nuclei stadfestar berre positive eksponeringar; fråvær av treff stadfestar ikkje retting.",
                "Results cover approved endpoints and the measured set. Nuclei confirms only positive exposures; no match does not confirm a fix."),
            ["source.service"] = ("Eksterne TLS-, SSH- og HTTP-fakta", "Eksterne TLS-, SSH- og HTTP-fakta", "External TLS, SSH and HTTP facts"),
            ["service.limitations"] = ("Avgrensning", "Avgrensing", "Limitation"),
            ["service.limit.positive_only"] = ("Bare positive innholdsfunn; ingen negativ sikkerhetsbekreftelse.", "Berre positive innhaldsfunn; inga negativ tryggleiksstadfesting.", "Positive content findings only; no negative safety confirmation."),
            ["service.limit.gost_engine_unsupported"] = ("GOST-motoren er ikke kvalifisert; andre målte chiffere vises separat.", "GOST-motoren er ikkje kvalifisert; andre målte chiffer vert viste separat.", "The GOST engine is not qualified; other measured ciphers are reported separately."),
            ["service.limit.client_simulation_not_run"] = ("Klientsimulering er ikke utført.", "Klientsimulering er ikkje utført.", "Client simulation was not performed."),
            ["service.fact.trusted"] = ("Sertifikatkjede betrodd", "Sertifikatkjede tiltrudd", "Certificate chain trusted"),
            ["service.fact.matches"] = ("Godkjent vertsnavn samsvarer", "Godkjent vertsnamn samsvarer", "Approved hostname matches"),
            ["service.fact.notAfter"] = ("Sertifikatet utløper", "Sertifikatet går ut", "Certificate expires"),
            ["service.fact.tls10"] = ("TLS1.0 akseptert", "TLS1.0 akseptert", "TLS1.0 accepted"),
            ["service.fact.tls11"] = ("TLS1.1 akseptert", "TLS1.1 akseptert", "TLS1.1 accepted"),
            ["service.fact.tls12"] = ("TLS1.2 akseptert", "TLS1.2 akseptert", "TLS1.2 accepted"),
            ["service.fact.tls13"] = ("TLS1.3 akseptert", "TLS1.3 akseptert", "TLS1.3 accepted"),
            ["service.fact.weakCiphers"] = ("Svake chiffere i testet utvalg", "Svake chiffer i testa utval", "Weak ciphers in the tested set"),
            ["service.fact.weakAlgorithms"] = ("Svake tilbudte SSH-algoritmer", "Svake tilbydde SSH-algoritmar", "Weak offered SSH algorithms"),
            ["service.fact.hostKeyBits"] = ("Minste målte vertsnøkkel, bit (ikke styrkevurdering)", "Minste målte vertsnøkkel, bit (ikkje styrkevurdering)", "Minimum measured host key bits (not a strength assessment)"),
            ["service.fact.matched"] = ("Innholdstreff", "Innhaldstreff", "Content match"),
            ["service.fact.evidenceKind"] = ("Type grunnlag", "Type grunnlag", "Evidence kind"),
            ["service.value.content"] = ("Innhold", "Innhald", "Content"),
            ["service.value.protocol"] = ("Protokoll", "Protokoll", "Protocol"),
            ["service.value.version"] = ("Bare versjon, ubekreftet", "Berre versjon, ustadfesta", "Version only, unverified"),
        };
        foreach (var pair in Assessment.ServiceTexts.Titles) labels.Add("information." + pair.Key, pair.Value);
        return labels;
    }
}
