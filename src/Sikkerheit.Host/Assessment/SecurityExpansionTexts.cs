namespace Sikkerheit.Host.Assessment;

internal static class SecurityExpansionTexts
{
    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["WIN-015"] = ("Programvareinventar", "Programvareinventar", "Software inventory"),
        ["WIN-016"] = ("Utdatert eller sårbar programvare", "Utdatert eller sårbar programvare", "Outdated or vulnerable software"),
        ["WIN-017"] = ("Defender-beskyttelsen trenger gjennomgang", "Defender-vernet treng gjennomgang", "Review Defender protection settings"),
        ["WIN-018"] = ("Lokal påloggingspolicy trenger gjennomgang", "Lokal påloggingspolicy treng gjennomgang", "Review local sign-in policy"),
        ["WIN-019"] = ("Påkrevd sikkerhetslogging er ikke slått på", "Påkravd tryggleikslogging er ikkje slått på", "Required security auditing is not active"),
        ["WIN-020"] = ("Lokale kontoer trenger gjennomgang", "Lokale kontoar treng gjennomgang", "Review local account security"),
        ["WIN-021"] = ("LAPS-rotasjon er ikke bekreftet", "LAPS-rotasjon er ikkje stadfesta", "LAPS rotation is not confirmed"),
        ["WIN-022"] = ("Virtualiseringsbasert sikkerhet trenger gjennomgang", "Virtualiseringsbasert tryggleik treng gjennomgang", "Review virtualization-based security"),
        ["WIN-023"] = ("Eldre protokoller eller tjenester er aktive", "Eldre protokollar eller tenester er aktive", "Legacy protocols or services are enabled"),
        ["WIN-025"] = ("Beskyttelse av legitimasjon trenger gjennomgang", "Vern av legitimasjon treng gjennomgang", "Review credential protection"),
        ["SYS-010"] = ("Uønsket programvare er installert", "Uønskt programvare er installert", "Unwanted software is installed"),
        ["M365-008"] = ("Intune-enheter trenger gjennomgang", "Intune-einingar treng gjennomgang", "Review Intune device compliance"),
        ["M365-009"] = ("Defender-enheter trenger gjennomgang", "Defender-einingar treng gjennomgang", "Review Defender endpoint health and risk"),
        ["M365-010"] = ("Microsoft Secure Score er under policygrensen", "Microsoft Secure Score er under policygrensa", "Microsoft Secure Score is below the policy threshold"),
    };

    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["WIN-015"] = ("Gjennomgå programvare fra maskinen og innlastede brukerprofiler.", "Gå gjennom programvare frå maskina og innlasta brukarprofilar.", "Review software registered for the machine and loaded user profiles."),
        ["WIN-016"] = ("Bekreft produktsamsvar og katalogens dato; oppdater berørte programmer.", "Stadfest produktsamsvar og datoen til katalogen; oppdater råka program.", "Confirm product mappings and catalog freshness, then update affected software."),
        ["WIN-017"] = ("Kontroller skyvern, manipuleringsvern, PUA, ASR og unntak i Defender.", "Kontroller skyvern, manipuleringsvern, PUA, ASR og unntak i Defender.", "Review Defender cloud protection, tamper protection, PUA, ASR and exclusions."),
        ["WIN-018"] = ("Kontroller maskinens inaktivitetsgrense, UAC og policy for lokale passord og kontolåsing.", "Kontroller inaktivitetsgrensa, UAC og policy for lokale passord og kontolåsing.", "Review machine inactivity lock, UAC, local password length and account lockout policy."),
        ["WIN-019"] = ("Slå på de påkrevde underkategoriene for sikkerhetslogging.", "Slå på dei påkravde underkategoriane for tryggleikslogging.", "Enable the required security audit subcategories."),
        ["WIN-020"] = ("Deaktiver ubrukt gjestekonto og krev passord for aktive lokale kontoer.", "Deaktiver ubrukt gjestekonto og krev passord for aktive lokale kontoar.", "Disable unused Guest access and require passwords for active local accounts."),
        ["WIN-021"] = ("Kontroller effektiv LAPS-policy og fersk vellykket sikkerhetskopiering av passordet.", "Kontroller effektiv LAPS-policy og fersk vellukka tryggingskopiering av passordet.", "Review effective LAPS policy and a recent successful password backup event."),
        ["WIN-022"] = ("Kontroller maskinvarestøtte og policy før VBS, minneintegritet eller Credential Guard aktiveres.", "Kontroller maskinvarestøtte og policy før VBS, minneintegritet eller Credential Guard blir aktiverte.", "Review hardware support and policy before enabling VBS, memory integrity or Credential Guard."),
        ["WIN-023"] = ("Kartlegg avhengigheter før SMBv1-klient og unødvendige eldre tjenester deaktiveres.", "Kartlegg avhengigheiter før SMBv1-klient og unødvendige eldre tenester blir deaktiverte.", "Review dependencies before disabling the SMBv1 client and unnecessary legacy services."),
        ["WIN-025"] = ("Kontroller faktisk LSA-prosessbeskyttelse og WDigest-innstillingen. Test programkompatibilitet før endringer.", "Kontroller faktisk LSA-prosessvern og WDigest-innstillinga. Test programkompatibilitet før endringar.", "Verify LSA process protection and the WDigest setting. Test application compatibility before changing them."),
        ["SYS-010"] = ("Avinstaller programmene eller avtal med kunden at de skal være der.", "Avinstaller programma eller avtal med kunden at dei skal vere der.", "Uninstall the programs or agree with the customer that they may stay."),
        ["M365-008"] = ("Gjennomgå enhetenes samsvar, kryptering og siste Intune-synkronisering.", "Gå gjennom samsvar, kryptering og siste Intune-synkronisering for einingane.", "Review device compliance, encryption and last Intune synchronization."),
        ["M365-009"] = ("Gjennomgå risiko, sensorhelse og registrering for forventede Entra-enheter.", "Gå gjennom risiko, sensorhelse og registrering for venta Entra-einingar.", "Review risk, sensor health and onboarding for the expected Entra devices."),
        ["M365-010"] = ("Gjennomgå forbedringstiltakene i Microsoft Secure Score og avtal en realistisk terskel.", "Gå gjennom forbetringstiltaka i Microsoft Secure Score og avtal ei realistisk grense.", "Review Microsoft Secure Score improvement actions and agree an appropriate threshold."),
    };

    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["security.inventory"] = ("Avgrenset programvareinventar er samlet inn.", "Avgrensa programvareinventar er samla inn.", "The scoped software inventory was collected."),
        ["security.pass"] = ("De målte innstillingene oppfyller policyen.", "Dei målte innstillingane oppfyller policyen.", "The measured settings meet the policy."),
        ["security.fail"] = ("Minst én målt innstilling oppfyller ikke policyen.", "Minst éi målt innstilling oppfyller ikkje policyen.", "At least one measured setting does not meet the policy."),
        ["security.unknown"] = ("Nødvendige fakta er ukjente eller ufullstendige.", "Naudsynte fakta er ukjende eller ufullstendige.", "Required facts are unknown or incomplete."),
        ["software.pass"] = ("Alle kartlagte programmer er innenfor den ferske katalogen ({revision}).", "Alle kartlagde program er innanfor den ferske katalogen ({revision}).", "All mapped software meets the fresh catalog ({revision})."),
        ["software.fail"] = ("Katalog {revision}: {updates} utdaterte produkter. Berørte CVE-er: {cves}.", "Katalog {revision}: {updates} utdaterte produkt. Råka CVE-ar: {cves}.", "Catalog {revision}: {updates} outdated products. Affected CVEs: {cves}."),
        ["software.kev_fail"] = ("Katalog {revision}: {updates} utdaterte produkter. Berørte CVE-er: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} berørte CVE-er med kjent utnyttelse: {kevCves}; {kevRansomwareCount} med bekreftet bruk i løsepengekampanjer. Dette beviser ikke et innbrudd på enheten.",
            "Katalog {revision}: {updates} utdaterte produkt. Råka CVE-ar: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} råka CVE-ar med kjend utnytting: {kevCves}; {kevRansomwareCount} med stadfesta bruk i løysepengekampanjar. Dette provar ikkje eit innbrot på eininga.",
            "Catalog {revision}: {updates} outdated products. Affected CVEs: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} affected CVEs with known exploitation: {kevCves}; {kevRansomwareCount} with confirmed ransomware campaign use. This does not establish a compromise of this device."),
        ["software.kev_stale_fail"] = ("Katalog {revision}: {updates} utdaterte produkter. Berørte CVE-er: {cves}. Det utdaterte CISA KEV-uttrekket {kevRevision} ({kevSourceAt}) inneholder {kevAffectedCount} av disse: {kevCves}. Oppdater kilden; dette beviser ikke et innbrudd på enheten.",
            "Katalog {revision}: {updates} utdaterte produkt. Råka CVE-ar: {cves}. Det utdaterte CISA KEV-uttrekket {kevRevision} ({kevSourceAt}) inneheld {kevAffectedCount} av desse: {kevCves}. Oppdater kjelda; dette provar ikkje eit innbrot på eininga.",
            "Catalog {revision}: {updates} outdated products. Affected CVEs: {cves}. The stale CISA KEV snapshot {kevRevision} ({kevSourceAt}) lists {kevAffectedCount} of these: {kevCves}. Refresh the source; this does not establish a compromise of this device."),
        ["software.outdated_named"] = ("Utdatert: {products}. Katalogen har ingen kjente CVE-er for disse versjonene. Katalog {revision}.",
            "Utdatert: {products}. Katalogen har ingen kjende CVE-ar for desse versjonane. Katalog {revision}.",
            "Outdated: {products}. The catalog has no known CVEs for these versions. Catalog {revision}."),
        ["software.fail_named"] = ("Må oppdateres: {products}. Berørte CVE-er: {cves}. Katalog {revision}.",
            "Må oppdaterast: {products}. Råka CVE-ar: {cves}. Katalog {revision}.",
            "Needs updating: {products}. Affected CVEs: {cves}. Catalog {revision}."),
        ["software.kev_fail_named"] = ("Må oppdateres: {products}. Berørte CVE-er: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} berørte CVE-er med kjent utnyttelse: {kevCves}; {kevRansomwareCount} med bekreftet bruk i løsepengekampanjer. Dette beviser ikke et innbrudd på enheten. Katalog {revision}.",
            "Må oppdaterast: {products}. Råka CVE-ar: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} råka CVE-ar med kjend utnytting: {kevCves}; {kevRansomwareCount} med stadfesta bruk i løysepengekampanjar. Dette provar ikkje eit innbrot på eininga. Katalog {revision}.",
            "Needs updating: {products}. Affected CVEs: {cves}. CISA KEV {kevRevision} ({kevSourceAt}): {kevAffectedCount} affected CVEs with known exploitation: {kevCves}; {kevRansomwareCount} with confirmed ransomware campaign use. This does not establish a compromise of this device. Catalog {revision}."),
        ["software.kev_stale_fail_named"] = ("Må oppdateres: {products}. Berørte CVE-er: {cves}. Det utdaterte CISA KEV-uttrekket {kevRevision} ({kevSourceAt}) inneholder {kevAffectedCount} av disse: {kevCves}. Oppdater kilden; dette beviser ikke et innbrudd på enheten. Katalog {revision}.",
            "Må oppdaterast: {products}. Råka CVE-ar: {cves}. Det utdaterte CISA KEV-uttrekket {kevRevision} ({kevSourceAt}) inneheld {kevAffectedCount} av desse: {kevCves}. Oppdater kjelda; dette provar ikkje eit innbrot på eininga. Katalog {revision}.",
            "Needs updating: {products}. Affected CVEs: {cves}. The stale CISA KEV snapshot {kevRevision} ({kevSourceAt}) lists {kevAffectedCount} of these: {kevCves}. Refresh the source; this does not establish a compromise of this device. Catalog {revision}."),
        ["software.unknown"] = ("Programvare eller katalogdata kan ikke vurderes fullstendig.", "Programvare eller katalogdata kan ikkje vurderast fullstendig.", "Software or catalog data cannot be assessed completely."),
        ["unwanted.not_configured"] = ("Ingen liste over uønsket programvare er satt opp.", "Det er ikkje sett opp nokon liste over uønskt programvare.", "No list of unwanted software is set up."),
        ["unwanted.no_inventory"] = ("Det finnes ikke ferskt programvareinventar fra agenten.", "Det finst ikkje ferskt programvareinventar frå agenten.", "There is no fresh software inventory from the agent."),
        ["unwanted.none"] = ("Ingen programmer fra listen er funnet.", "Ingen program frå lista er funne.", "No program from the list was found."),
        ["unwanted.partial"] = ("Ingen programmer fra listen er funnet, men inventaret er ufullstendig.", "Ingen program frå lista er funne, men inventaret er ufullstendig.", "No program from the list was found, but the inventory is incomplete."),
        ["unwanted.found"] = ("Programmer fra listen er funnet ({count}): {names}.", "Program frå lista er funne ({count}): {names}.", "Programs from the list were found ({count}): {names}."),
        ["cloud.pass"] = ("De målte skytjenestedataene oppfyller policyen.", "Dei målte skytenestedataa oppfyller policyen.", "The measured cloud service data meets the policy."),
        ["cloud.fail"] = ("Skytjenesten rapporterer avvik fra policyen.", "Skytenesta rapporterer avvik frå policyen.", "The cloud service reports deviations from the policy."),
        ["cloud.unknown"] = ("Skytjenestedata eller forventet enhetsdekning er ufullstendig.", "Skytenestedata eller venta einingsdekning er ufullstendig.", "Cloud data or expected device coverage is incomplete."),
    };
}
