namespace Sikkerheit.Host.Assessment;

internal static class AssuranceTexts
{
    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["SYS-004"] = ("Dekning av enheter", "Dekning av einingar", "Device coverage"),
        ["SYS-005"] = ("Sikkerhetskopiering og oppbevaring", "Tryggingskopiering og oppbevaring", "Backup health and retention"),
        ["SYS-006"] = ("Gjenoppretting er ikke bekreftet", "Gjenoppretting er ikkje stadfesta", "Restore is not confirmed"),
        ["SYS-007"] = ("Videresending og innboksregler", "Vidaresending og innboksreglar", "Mail forwarding and inbox rules"),
        ["SYS-008"] = ("SMTP-autentisering", "SMTP-autentisering", "SMTP authentication"),
        ["SYS-009"] = ("SPF, DKIM og DMARC", "SPF, DKIM og DMARC", "SPF, DKIM and DMARC"),
        ["SYS-011"] = ("Gamle brukere og maskiner i Active Directory", "Gamle brukarar og maskiner i Active Directory", "Stale users and computers in Active Directory"),
        ["SYS-012"] = ("Antall domeneadministratorer", "Talet på domeneadministratorar", "Number of domain administrators"),
        ["M365-011"] = ("Tilganger for applikasjoner", "Tilgangar for applikasjonar", "Application permissions"),
        ["M365-012"] = ("Applikasjonseiere og legitimasjon", "Applikasjonseigarar og legitimasjon", "Application owners and credentials"),
    };
    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["SYS-004"] = ("Avklar koblinger og manglende eller gamle enhetsdata.", "Avklar koplingar og manglande eller gamle einingsdata.", "Review device bindings and missing or stale protection coverage."),
        ["SYS-005"] = ("Kontroller sikkerhetskopier, feil og avtalt oppbevaring hos leverandøren.", "Kontroller tryggingskopiar, feil og avtalt oppbevaring hjå leverandøren.", "Review backup jobs, failures and agreed retention with the provider."),
        ["SYS-006"] = ("Gjennomfør og dokumenter en avtalt gjenopprettingstest.", "Gjennomfør og dokumenter ein avtalt gjenopprettingstest.", "Perform and document an agreed restore test."),
        ["SYS-007"] = ("Gjennomgå videresending og regler som skjuler meldinger; bekreft unntak.", "Gå gjennom vidaresending og reglar som skjuler meldingar; stadfest unntak.", "Review forwarding and rules that hide messages; confirm approved exceptions."),
        ["SYS-008"] = ("Deaktiver unødvendig SMTP-autentisering etter kontroll av avhengigheter.", "Deaktiver unødvendig SMTP-autentisering etter kontroll av avhengigheiter.", "Review dependencies and disable unnecessary SMTP authentication."),
        ["SYS-009"] = ("Gjennomgå publiserte SPF-, DKIM- og DMARC-innstillinger.", "Gå gjennom publiserte SPF-, DKIM- og DMARC-innstillingar.", "Review the published SPF, DKIM and DMARC settings."),
        ["SYS-011"] = ("Deaktiver eller slett brukere og maskiner som ikke er i bruk, etter avtale med kunden.", "Deaktiver eller slett brukarar og maskiner som ikkje er i bruk, etter avtale med kunden.", "Disable or remove unused users and computers after agreeing with the customer."),
        ["SYS-012"] = ("Reduser antall domeneadministratorer; bruk egne administratorkontoer kun ved behov.", "Reduser talet på domeneadministratorar; bruk eigne administratorkontoar berre ved behov.", "Reduce the number of domain administrators; use separate admin accounts only when needed."),
        ["M365-011"] = ("Vurder nødvendigheten av sensitive app-tilganger og godkjente unntak.", "Vurder behovet for sensitive app-tilgangar og godkjende unntak.", "Review sensitive application grants and approved exceptions."),
        ["M365-012"] = ("Avklar eiere og roter legitimasjon som utløper; verdier samles ikke inn.", "Avklar eigarar og roter legitimasjon som går ut; verdiar blir ikkje samla inn.", "Assign accountable owners and rotate expiring credentials; secret values are not collected."),
    };
    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["assurance.pass"] = ("De bekreftede opplysningene oppfyller policyen.", "Dei stadfesta opplysningane oppfyller policyen.", "The verified source facts meet the policy."),
        ["directory.stale"] = ("Brukere og maskiner uten pålogging i perioden: {count}.", "Brukarar og maskiner utan pålogging i perioden: {count}.", "Users and computers without a sign-in in the period: {count}."),
        ["directory.stale_ok"] = ("Gamle brukere og maskiner innenfor grensen: {count}.", "Gamle brukarar og maskiner innanfor grensa: {count}.", "Stale users and computers within the limit: {count}."),
        ["directory.admins"] = ("Aktive domeneadministratorer: {count}, over grensen.", "Aktive domeneadministratorar: {count}, over grensa.", "Active domain administrators: {count}, above the limit."),
        ["directory.admins_ok"] = ("Aktive domeneadministratorer: {count}.", "Aktive domeneadministratorar: {count}.", "Active domain administrators: {count}."),
        ["assurance.fail"] = ("Avvik fra policyen: {count}.", "Avvik frå policyen: {count}.", "Policy deviations: {count}."),
        ["assurance.unknown"] = ("Datagrunnlaget, omfanget eller koblingene er ufullstendige eller gamle.", "Datagrunnlaget, omfanget eller koplingane er ufullstendige eller gamle.", "Source data, expected scope or bindings are incomplete or stale."),
        ["assurance.not_applicable.no_pcs"] = ("Kunden har ingen PC-er i bruk i Atera og ingen PC-er med Sikkerheit-programmet.", "Kunden har ingen PC-ar i bruk i Atera og ingen PC-ar med Sikkerheit-programmet.", "The customer has no workstations in use in Atera and no PCs with the Sikkerheit agent."),
        ["assurance.not_applicable"] = ("Ingen lokalt administrerte applikasjoner i den komplette listen.", "Ingen lokalt administrerte applikasjonar i den komplette lista.", "The complete inventory contains no locally managed applications."),
    };
}
