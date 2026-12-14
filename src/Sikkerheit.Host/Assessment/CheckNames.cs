namespace Sikkerheit.Host.Assessment;

/// <summary>
/// One name per check: what the portal calls a check (check.&lt;id&gt; in its dictionaries), for the reports from
/// snapshot v9 and the half-year revision. A name is a topic («BitLocker på systemdisken»), never a claim that a problem
/// next to it would contradict. CheckNamesTests keeps this table equal to the portal's.
/// </summary>
public static class CheckNames
{
    private static readonly Dictionary<string, (string Nb, string Nn, string En)> Names = new(StringComparer.Ordinal)
    {
        ["M365-001"] = ("MFA-metode for brukere", "MFA-metode for brukarar", "MFA method for users"),
        ["M365-002"] = ("MFA-metode for administratorer", "MFA-metode for administratorar", "MFA method for administrators"),
        ["M365-003"] = ("Krav om MFA ved pålogging", "Krav om MFA ved innlogging", "MFA enforcement at sign-in"),
        ["M365-004"] = ("Blokkering av eldre autentisering", "Blokkering av eldre autentisering", "Legacy authentication blocking"),
        ["M365-005"] = ("Antall globale administratorer", "Talet på globale administratorar", "Number of global administrators"),
        ["M365-006"] = ("Brukersamtykke til apper", "Brukarsamtykke til appar", "User consent to applications"),
        ["M365-007"] = ("Inaktive brukerkontoer", "Inaktive brukarkontoar", "Inactive user accounts"),
        ["M365-008"] = ("Samsvar for Intune-enheter", "Samsvar for Intune-einingar", "Intune device compliance"),
        ["M365-009"] = ("Defender-enhetshelse", "Defender-einingshelse", "Defender endpoint health"),
        ["M365-010"] = ("Microsoft Secure Score", "Microsoft Secure Score", "Microsoft Secure Score"),
        ["M365-011"] = ("Applikasjonstilganger", "Applikasjonstilgangar", "Application permissions"),
        ["M365-012"] = ("Applikasjonseiere og legitimasjon", "Applikasjonseigarar og legitimasjon", "Application owners and credentials"),
        ["WIN-001"] = ("Ledig plass på systemdisken", "Ledig plass på systemdisken", "Free space on the system volume"),
        ["WIN-002"] = ("BitLocker på systemdisken", "BitLocker på systemdisken", "BitLocker on the system volume"),
        ["WIN-003"] = ("Antivirus", "Antivirus", "Antivirus"),
        ["WIN-004"] = ("Signaturer i Microsoft Defender", "Signaturar i Microsoft Defender", "Microsoft Defender signatures"),
        ["WIN-005"] = ("Brannmur", "Brannmur", "Firewall"),
        ["WIN-006"] = ("Windows Update", "Windows Update", "Windows Update"),
        ["WIN-007"] = ("Ventende omstart", "Ventande omstart", "Pending restart"),
        ["WIN-008"] = ("Lokale administratorer", "Lokale administratorar", "Local administrators"),
        ["WIN-009"] = ("Secure Boot", "Secure Boot", "Secure Boot"),
        ["WIN-010"] = ("Tilkobling til Entra", "Tilkopling til Entra", "Entra join"),
        ["WIN-011"] = ("Operativsystem", "Operativsystem", "Operating system"),
        ["WIN-012"] = ("TPM 2.0-status", "TPM 2.0-status", "TPM 2.0 state"),
        ["WIN-013"] = ("Nettverksautentisering for RDP", "Nettverksautentisering for RDP", "RDP Network Level Authentication"),
        ["WIN-014"] = ("SMBv1-server", "SMBv1-tenar", "SMBv1 server"),
        ["WIN-015"] = ("Programvareinventar", "Programvareinventar", "Software inventory"),
        ["WIN-016"] = ("Programvareoppdateringer og sårbarheter", "Programvareoppdateringar og sårbarheiter", "Software updates and vulnerabilities"),
        ["WIN-017"] = ("Defender-beskyttelse", "Defender-vern", "Defender protection settings"),
        ["WIN-018"] = ("Lokal påloggingspolicy", "Lokal påloggingspolicy", "Local sign-in policy"),
        ["WIN-019"] = ("Sikkerhetslogging i Windows", "Tryggleikslogging i Windows", "Security audit policy"),
        ["WIN-020"] = ("Sikkerhet for lokale kontoer", "Tryggleik for lokale kontoar", "Local account security"),
        ["WIN-021"] = ("Windows LAPS-rotasjon", "Windows LAPS-rotasjon", "Windows LAPS rotation"),
        ["WIN-022"] = ("VBS og minneintegritet", "VBS og minneintegritet", "VBS and memory integrity"),
        ["WIN-023"] = ("Eldre protokoller og tjenester", "Eldre protokollar og tenester", "Legacy protocols and services"),
        ["WIN-024"] = ("Brede administrasjonsregler i brannmuren", "Breie administrasjonsreglar i brannmuren", "Broad management firewall rules"),
        ["WIN-025"] = ("LSA- og WDigest-beskyttelse", "LSA- og WDigest-vern", "LSA and WDigest protection"),
        ["MAC-001"] = ("Ledig diskplass", "Ledig diskplass", "Free disk space"),
        ["MAC-002"] = ("FileVault", "FileVault", "FileVault"),
        ["MAC-003"] = ("macOS-brannmur", "macOS-brannmur", "macOS firewall"),
        ["MAC-004"] = ("Gatekeeper", "Gatekeeper", "Gatekeeper"),
        ["MAC-005"] = ("System Integrity Protection", "System Integrity Protection", "System Integrity Protection"),
        ["MAC-006"] = ("Oppdateringsinnstillinger", "Oppdateringsinnstillingar", "Update settings"),
        ["MAC-007"] = ("Antall lokale administratorer", "Tal på lokale administratorar", "Local administrator count"),
        ["MAC-008"] = ("macOS-inventar", "macOS-inventar", "macOS inventory"),
        ["MAC-009"] = ("Skjermlås på Mac", "Skjermlås på Mac", "Mac screen lock"),
        ["MAC-010"] = ("Kvitteringer for sikkerhetsoppdateringer på Mac", "Kvitteringar for tryggingsoppdateringar på Mac", "Mac security update receipts"),
        ["LIN-001"] = ("Ledig plass på rootvolumet", "Ledig plass på rootvolumet", "Root volume free space"),
        ["LIN-002"] = ("Kryptering av rootvolumet", "Kryptering av rootvolumet", "Root volume encryption"),
        ["LIN-003"] = ("Linux-brannmurtjenester", "Linux-brannmurtenester", "Linux firewall services"),
        ["LIN-004"] = ("Globale SSH-innstillinger", "Globale SSH-innstillingar", "Global SSH defaults"),
        ["LIN-005"] = ("Automatiske Linux-oppdateringer", "Automatiske Linux-oppdateringar", "Automatic Linux updates"),
        ["LIN-006"] = ("Linux-sikkerhetsmoduler", "Linux-tryggingsmodular", "Linux security modules"),
        ["LIN-007"] = ("Secure Boot på Linux", "Secure Boot på Linux", "Linux Secure Boot"),
        ["LIN-008"] = ("Tidssynkronisering på Linux", "Tidssynkronisering på Linux", "Linux time synchronization"),
        ["LIN-009"] = ("Sikkerhetsinnstillinger i Linux-kjernen", "Tryggingsinnstillingar i Linux-kjernen", "Linux kernel hardening"),
        ["LIN-010"] = ("Linux-distribusjon og versjon", "Linux-distribusjon og versjon", "Linux distribution and version"),
        ["LIN-011"] = ("Direkte sudo- og wheel-medlemmer", "Direkte sudo- og wheel-medlemmer", "Direct sudo and wheel members"),
        ["LIN-012"] = ("Linux-audit og journallagring", "Linux-audit og journallagring", "Linux audit and journal storage"),
        ["SYS-001"] = ("Rapportering fra agenten", "Rapportering frå agenten", "Agent reporting"),
        ["SYS-002"] = ("Windows-versjon og støtte", "Windows-versjon og støtte", "Windows version and support"),
        ["SYS-003"] = ("Sikkerhetsoppdateringer i Windows", "Tryggingsoppdateringar i Windows", "Windows security updates"),
        ["SYS-010"] = ("Uønsket programvare", "Uønskt programvare", "Unwanted software"),
        ["SYS-004"] = ("Dekning av enheter", "Dekning av einingar", "Device coverage"),
        ["SYS-005"] = ("Sikkerhetskopiering og oppbevaring", "Tryggingskopiering og oppbevaring", "Backup health and retention"),
        ["SYS-006"] = ("Gjenopprettingstester", "Gjenopprettingstestar", "Restore tests"),
        ["SYS-007"] = ("Videresending og innboksregler", "Vidaresending og innboksreglar", "Mail forwarding and inbox rules"),
        ["SYS-008"] = ("SMTP-autentisering", "SMTP-autentisering", "SMTP authentication"),
        ["SYS-009"] = ("SPF, DKIM og DMARC", "SPF, DKIM og DMARC", "SPF, DKIM and DMARC"),
        ["SYS-011"] = ("Gamle brukere og maskiner i AD", "Gamle brukarar og maskiner i AD", "Stale users and computers in AD"),
        ["SYS-012"] = ("Domeneadministratorer", "Domeneadministratorar", "Domain administrators"),
        ["DNS-001"] = ("SPF-policy for domene", "SPF-policy for domene", "Domain SPF policy"),
        ["DNS-002"] = ("DMARC-policy for domene", "DMARC-policy for domene", "Domain DMARC policy"),
        ["DNS-003"] = ("MTA-STS-policy", "MTA-STS-policy", "MTA-STS policy"),
        ["DNS-004"] = ("SMTP TLS-rapportering", "SMTP TLS-rapportering", "SMTP TLS reporting"),
        ["DNS-005"] = ("DNSSEC-validering", "DNSSEC-validering", "DNSSEC validation"),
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

    static CheckNames()
    {
        foreach (var (id, name) in DeviceHealthTexts.Names) Names.Add(id, name);
    }

    public static IEnumerable<string> Ids => Names.Keys;

    public static bool Has(string checkId) => Names.ContainsKey(checkId);

    /// <summary>The check's name in the language; an unknown check keeps its id.</summary>
    public static string Name(string checkId, string language) => Names.TryGetValue(checkId, out var name)
        ? language switch { "nn" => name.Nn, "en" => name.En, _ => name.Nb }
        : checkId;
}
