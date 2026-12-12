using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>
/// Texts of rules in nb, nn and en (01 «Язык портала и отчёта»): title and recommendation per check, explanation per
/// outcome key. Drafts for review by a person who approves the texts (question 9 in 08).
/// </summary>
public static class Texts
{
    public static readonly string[] Languages = ["nb", "nn", "en"];

    /// <summary>Accept-Language → nb, nn or en; anything else falls back to nb without an error.</summary>
    public static string Language(string? acceptLanguage)
    {
        if (string.IsNullOrWhiteSpace(acceptLanguage) || acceptLanguage.Length > 35)
        {
            return "nb";
        }
        foreach (var part in acceptLanguage.Split(','))
        {
            var tag = part.Split(';')[0].Trim().ToLowerInvariant();
            var primary = tag.Split('-')[0];
            if (primary is "nb" or "nn" or "en")
            {
                return primary;
            }
            if (primary == "no")
            {
                return "nb";
            }
        }
        return "nb";
    }

    private static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new(StringComparer.Ordinal)
    {
        ["M365-001"] = ("Registrering av MFA-metoder for brukere", "Registrering av MFA-metodar for brukarar", "MFA method registration for users"),
        ["M365-002"] = ("Registrering av MFA-metoder for administratorer", "Registrering av MFA-metodar for administratorar", "MFA method registration for administrators"),
        ["M365-003"] = ("Krav om MFA ved pålogging", "Krav om MFA ved innlogging", "MFA enforcement at sign-in"),
        ["M365-004"] = ("Eldre autentisering er ikke blokkert", "Eldre autentisering er ikkje blokkert", "Legacy authentication is not blocked"),
        ["M365-005"] = ("Antall globale administratorer er utenfor anbefalt område", "Talet på globale administratorar er utanfor tilrådd område", "Number of global administrators is outside the recommended range"),
        ["M365-006"] = ("Brukere kan gi samtykke til apper", "Brukarar kan gje samtykke til appar", "Users can consent to applications"),
        ["M365-007"] = ("Inaktiv brukerkonto", "Inaktiv brukarkonto", "Inactive user account"),
    };

    private static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new(StringComparer.Ordinal)
    {
        ["M365-001"] = ("Kontroller registrerte metoder mot kundens policy. Registrer en godkjent metode, for eksempel Microsoft Authenticator eller FIDO2/passkey, dersom en slik metode mangler. Registrering alene bekrefter ikke at MFA kreves ved pålogging.",
            "Kontroller registrerte metodar mot policyen til kunden. Registrer ein godkjend metode, til dømes Microsoft Authenticator eller FIDO2/passkey, dersom ein slik metode manglar. Registrering åleine stadfestar ikkje at MFA er kravd ved innlogging.",
            "Check registered methods against the customer's policy. Register an accepted method, such as Microsoft Authenticator or FIDO2/passkey, if one is missing. Registration alone does not confirm MFA enforcement at sign-in."),
        ["M365-002"] = ("Kontroller administratorens registrerte metoder mot kundens policy. Når phishing-resistent registrering kreves, registrer og test en egnet FIDO2/passkey, Windows Hello for Business eller støttet plattformlegitimasjon. Microsoft Authenticator eller telefon alene oppfyller ikke dette kravet. Registrering alene bekrefter ikke at metoden kreves ved pålogging eller fungerer på brukerens enhet.",
            "Kontroller administratoren sine registrerte metodar mot policyen til kunden. Når phishing-resistent registrering er kravd, registrer og test ein eigna FIDO2/passkey, Windows Hello for Business eller støtta plattformlegitimasjon. Microsoft Authenticator eller telefon åleine oppfyller ikkje dette kravet. Registrering åleine stadfestar ikkje at metoden er kravd ved innlogging eller fungerer på eininga til brukaren.",
            "Check the administrator's registered methods against the customer's policy. When phishing-resistant registration is required, register and test a suitable FIDO2/passkey, Windows Hello for Business or supported platform credential. Microsoft Authenticator or phone alone does not meet that requirement. Registration alone does not confirm sign-in enforcement or availability on the user's device."),
        ["M365-003"] = ("Gjennomgå MFA-dekningen i Security Defaults, aktive policyer for betinget tilgang og MFA per bruker, inkludert unntak, roller, grupper og vilkår. Avklar ubekreftet dekning før endringer. Bekreft uavhengig nødtilgang og test faktiske pålogginger før en avtalt endring settes i drift.",
            "Gå gjennom MFA-dekninga i Security Defaults, aktive policyar for vilkårsbunden tilgang og MFA per brukar, medrekna unntak, roller, grupper og vilkår. Avklar dekning som ikkje er stadfesta før endringar. Stadfest uavhengig naudtilgang og test faktiske innloggingar før ei avtalt endring vert sett i drift.",
            "Review MFA coverage in Security Defaults, active Conditional Access policies and per-user MFA, including exclusions, roles, groups and conditions. Resolve unconfirmed coverage before changes. Verify independent emergency access and actual sign-ins before putting an agreed change into effect."),
        ["M365-004"] = ("Blokker eldre autentisering med Security Defaults eller en betinget tilgangspolicy.",
            "Blokker eldre autentisering med Security Defaults eller ein policy for vilkårsbunden tilgang.",
            "Block legacy authentication with Security Defaults or a Conditional Access policy."),
        ["M365-005"] = ("Ha to til fire aktive globale administratorer, inkludert en nødkonto. Fjern rollen fra deaktiverte kontoer.",
            "Ha to til fire aktive globale administratorar, medrekna ein naudkonto. Fjern rolla frå deaktiverte kontoar.",
            "Keep two to four enabled global administrators, including an emergency access account. Remove the role from disabled accounts."),
        ["M365-006"] = ("Tillat bare samtykke for verifiserte utgivere med lav påvirkning, eller slå av brukersamtykke.",
            "Tillat berre samtykke for verifiserte utgjevarar med låg påverknad, eller slå av brukarsamtykke.",
            "Allow consent only for verified publishers with low-impact permissions, or turn user consent off."),
        ["M365-007"] = ("Vurder å deaktivere kontoen eller bekreft at den fortsatt trengs.",
            "Vurder å deaktivere kontoen eller stadfest at han framleis trengst.",
            "Consider disabling the account or confirm that it is still needed."),
    };

    private static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new(StringComparer.Ordinal)
    {
        ["common.informational_screen_lock"] = ("Låseinnstillingene vises til informasjon; faktisk låsing er ikke testet.", "Låseinnstillingane blir viste til informasjon; faktisk låsing er ikkje testa.", "The screen lock settings are shown for information; actual locking was not tested."),
        ["common.informational_source"] = ("Opplysningene vises kun til informasjon og er ikke vurdert mot policyen.", "Opplysningane blir berre viste til informasjon og er ikkje vurderte mot policyen.", "The source facts are shown for information and are not assessed against the policy."),
        ["common.informational_partial"] = ("Opplysningene er ufullstendige og vises kun til informasjon; de er ikke vurdert mot policyen.", "Opplysningane er ufullstendige og blir berre viste til informasjon; dei er ikkje vurderte mot policyen.", "The source facts are incomplete and shown for information; they are not assessed against the policy."),
        ["common.missing_observation"] = ("Ingen data for denne kontrollen i siste innsamling.", "Ingen data for denne kontrollen i siste innsamling.", "No data for this check in the last collection."),
        ["common.unavailable.permission_denied"] = ("Microsoft 365 nektet tilgang til dataene (manglende rettighet).", "Microsoft 365 nekta tilgang til dataa (manglande rett).", "Microsoft 365 denied access to the data (missing permission)."),
        ["common.unavailable.temporary_error"] = ("Dataene var midlertidig utilgjengelige; neste innsamling prøver igjen.", "Dataa var mellombels utilgjengelege; neste innsamling prøver igjen.", "The data was temporarily unavailable; the next collection retries."),
        ["common.unavailable.license_missing"] = ("Tenanten mangler lisensen som trengs for disse dataene.", "Tenanten manglar lisensen som trengst for desse dataa.", "The tenant lacks the license these data require."),
        ["common.unavailable.partial_data"] = ("Dataene var ufullstendige, så resultatet kan ikke fastslås.", "Dataa var ufullstendige, så resultatet kan ikkje fastslåast.", "The data was incomplete, so the result cannot be determined."),
        ["common.not_implemented"] = ("Kontrollen er ikke tilgjengelig ennå.", "Kontrollen er ikkje tilgjengeleg enno.", "The check is not available yet."),
        ["m365-001.pass"] = ("Registrerte metoder: {methods}. Minst én er en MFA-metode. Registrering viser ikke om MFA kreves ved pålogging (se M365-003).", "Registrerte metodar: {methods}. Minst éin er ein MFA-metode. Registrering viser ikkje om MFA er kravd ved pålogging (sjå M365-003).", "Registered methods: {methods}. At least one is an MFA method. Registration does not show whether MFA is required at sign-in (see M365-003)."),
        ["m365-001.fail"] = ("Registrerte metoder: {methods}. Ingen av dem er en MFA-metode. Maskinvare-OATH-tokener vises ikke ennå.", "Registrerte metodar: {methods}. Ingen av dei er ein MFA-metode. Maskinvare-OATH-token blir ikkje viste enno.", "Registered methods: {methods}. None is an MFA method. Hardware OATH tokens are not visible yet."),
        ["m365-001.not_applicable.disabled"] = ("Kontoen er deaktivert.", "Kontoen er deaktivert.", "The account is disabled."),
        ["m365-001.not_applicable.guest"] = ("Gjestekontoer vurderes ikke: metodene deres ligger i hjemmetenanten.", "Gjestekontoar blir ikkje vurderte: metodane deira ligg i heimetenanten.", "Guest accounts are not assessed: their methods live in their home tenant."),
        ["m365-001.not_applicable.excluded"] = ("Kontoen er unntatt i policyen (nødtilgang eller tjenestekonto).", "Kontoen er unnateken i policyen (naudtilgang eller tenestekonto).", "The account is excluded by policy (emergency access or service account)."),
        ["m365-001.not_applicable.sync_account"] = ("Synkroniseringskontoen til Entra Connect kan ikke ha MFA.", "Synkroniseringskontoen til Entra Connect kan ikkje ha MFA.", "The Entra Connect synchronization account cannot have MFA."),
        ["m365-002.pass"] = ("Administratoren har en MFA-metode: {methods}.", "Administratoren har ein MFA-metode: {methods}.", "The administrator has an MFA method: {methods}."),
        ["m365-002.fail"] = ("Administratoren har ingen MFA-metode. Registrerte metoder: {methods}. Maskinvare-OATH-tokener vises ikke ennå.", "Administratoren har ingen MFA-metode. Registrerte metodar: {methods}. Maskinvare-OATH-token blir ikkje viste enno.", "The administrator has no MFA method. Registered methods: {methods}. Hardware OATH tokens are not shown yet."),
        ["m365-002.pass.temporary"] = ("Administratoren har aktivert en rolle midlertidig (PIM) og har en MFA-metode: {methods}.", "Administratoren har aktivert ei rolle mellombels (PIM) og har ein MFA-metode: {methods}.", "The administrator activated a role temporarily (PIM) and has an MFA method: {methods}."),
        ["m365-002.fail.temporary"] = ("Administratoren har aktivert en rolle midlertidig (PIM) uten MFA-metode. Registrerte metoder: {methods}. Maskinvare-OATH-tokener vises ikke ennå.", "Administratoren har aktivert ei rolle mellombels (PIM) utan MFA-metode. Registrerte metodar: {methods}. Maskinvare-OATH-token blir ikkje viste enno.", "The administrator activated a role temporarily (PIM) without an MFA method. Registered methods: {methods}. Hardware OATH tokens are not shown yet."),
        ["m365-002.fail.guest"] = ("En gjest har en privilegert rolle; MFA-metodene kan ikke bekreftes her.", "Ein gjest har ei privilegert rolle; MFA-metodane kan ikkje stadfestast her.", "A guest holds a privileged role; their MFA methods cannot be confirmed here."),
        ["m365-002.not_applicable.no_role"] = ("Kontoen har ikke lenger en privilegert rolle.", "Kontoen har ikkje lenger ei privilegert rolle.", "The account no longer holds a privileged role."),
        ["m365-002.not_applicable.disabled"] = ("Administratorkontoen er deaktivert.", "Administratorkontoen er deaktivert.", "The administrator account is disabled."),
        ["m365-003.pass.security_defaults"] = ("Security Defaults er på. De krever MFA «ved behov», ikke ved hver pålogging.", "Security Defaults er på. Dei krev MFA «ved behov», ikkje ved kvar pålogging.", "Security Defaults are on. They require MFA when needed, not at every sign-in."),
        ["m365-003.pass.conditional_access"] = ("En aktiv policy for betinget tilgang krever MFA for alle brukere og apper ({policyId}).", "Ein aktiv policy for vilkårsbunden tilgang krev MFA for alle brukarar og appar ({policyId}).", "An active Conditional Access policy requires MFA for all users and applications ({policyId})."),
        ["m365-003.pass.per_user_mfa"] = ("MFA per bruker er håndhevet for alle brukere.", "MFA per brukar er handheva for alle brukarar.", "Per-user MFA is enforced for all users."),
        ["m365-003.unknown.per_user_enabled"] = ("MFA per bruker er slått på, men ikke håndhevet for alle; håndheving er ikke bekreftet.", "MFA per brukar er slått på, men ikkje handheva for alle; handheving er ikkje stadfesta.", "Per-user MFA is enabled but not enforced for everyone; enforcement is not confirmed."),
        ["m365-003.unknown.conditional_policies"] = ("Policyer krever MFA, men ingen gjelder ubetinget for alle; dekningen kan ikke bevises.", "Policyar krev MFA, men ingen gjeld utan vilkår for alle; dekninga kan ikkje provast.", "Policies require MFA, but none applies unconditionally to everyone; coverage cannot be proven."),
        ["m365-003.unknown.per_user_off"] = ("Håndheving av MFA kan ikke bekreftes. Slå på Security Defaults eller en policy for alle.", "Handheving av MFA kan ikkje stadfestast. Slå på Security Defaults eller ein policy for alle.", "MFA enforcement cannot be confirmed. Turn on Security Defaults or a policy for everyone."),
        ["m365-003.fail"] = ("Security Defaults er av, ingen policy krever MFA for alle, og MFA per bruker mangler for noen brukere.", "Security Defaults er av, ingen policy krev MFA for alle, og MFA per brukar manglar for nokre brukarar.", "Security Defaults are off, no policy requires MFA for everyone, and per-user MFA is missing for some users."),
        ["m365-004.pass.security_defaults"] = ("Security Defaults blokkerer eldre autentisering.", "Security Defaults blokkerer eldre autentisering.", "Security Defaults block legacy authentication."),
        ["m365-004.pass.conditional_access"] = ("En policy blokkerer eldre autentisering for alle.", "Ein policy blokkerer eldre autentisering for alle.", "A policy blocks legacy authentication for everyone."),
        ["m365-004.fail"] = ("Ingen policy blokkerer eldre autentisering, og Security Defaults er av.", "Ingen policy blokkerer eldre autentisering, og Security Defaults er av.", "No policy blocks legacy authentication, and Security Defaults are off."),
        ["m365-004.unknown.no_conditional_access"] = ("Uten betinget tilgang og med Security Defaults av kan blokkeringen ikke bekreftes.", "Utan vilkårsbunden tilgang og med Security Defaults av kan blokkeringa ikkje stadfestast.", "Without Conditional Access and with Security Defaults off, blocking cannot be confirmed."),
        ["m365-005.pass"] = ("{count} aktive globale administratorer.", "{count} aktive globale administratorar.", "{count} enabled global administrators."),
        ["m365-005.fail.too_few"] = ("Bare {count} aktiv global administrator. Én administrator er et enkelt feilpunkt.", "Berre {count} aktiv global administrator. Éin administrator er eit einskild feilpunkt.", "Only {count} enabled global administrator. One administrator is a single point of failure."),
        ["m365-005.fail.too_many"] = ("{count} aktive globale administratorer er flere enn anbefalt.", "{count} aktive globale administratorar er fleire enn tilrådd.", "{count} enabled global administrators is more than recommended."),
        ["m365-005.pass.uncovered"] = ("{count} aktive globale administratorer. Roller utenfor policyen for M365-002: {roles}; vurder å legge dem til.", "{count} aktive globale administratorar. Roller utanfor policyen for M365-002: {roles}; vurder å leggje dei til.", "{count} enabled global administrators. Roles outside the M365-002 policy: {roles}; consider adding them."),
        ["m365-005.fail.too_few.uncovered"] = ("Bare {count} aktiv global administrator. Én administrator er et enkelt feilpunkt. Roller utenfor policyen for M365-002: {roles}.", "Berre {count} aktiv global administrator. Éin administrator er eit einskild feilpunkt. Roller utanfor policyen for M365-002: {roles}.", "Only {count} enabled global administrator. One administrator is a single point of failure. Roles outside the M365-002 policy: {roles}."),
        ["m365-005.fail.too_many.uncovered"] = ("{count} aktive globale administratorer er flere enn anbefalt. Roller utenfor policyen for M365-002: {roles}.", "{count} aktive globale administratorar er fleire enn tilrådd. Roller utanfor policyen for M365-002: {roles}.", "{count} enabled global administrators is more than recommended. Roles outside the M365-002 policy: {roles}."),
        ["m365-005.unknown.groups"] = ("Medlemmene av en gruppe med rollen kunne ikke leses.", "Medlemene av ei gruppe med rolla kunne ikkje lesast.", "Members of a group holding the role could not be read."),
        ["m365-006.fail.legacy"] = ("Brukere kan gi samtykke til alle apper ({policies}).", "Brukarar kan gje samtykke til alle appar ({policies}).", "Users can consent to any application ({policies})."),
        ["m365-006.fail.not_allowed"] = ("Samtykkepolicyen er ikke tillatt av kundens policy ({policies}).", "Samtykkepolicyen er ikkje tillaten av policyen til kunden ({policies}).", "The consent policy is not allowed by the customer policy ({policies})."),
        ["m365-006.pass.disabled"] = ("Brukersamtykke til apper er slått av.", "Brukarsamtykke til appar er slått av.", "User consent to applications is turned off."),
        ["m365-006.pass.allowed"] = ("Bare tillatte samtykkepolicyer er i bruk ({policies}).", "Berre tillatne samtykkepolicyar er i bruk ({policies}).", "Only allowed consent policies are in use ({policies})."),
        ["m365-006.unknown.custom"] = ("En egendefinert samtykkepolicy er i bruk; den må vurderes manuelt.", "Ein eigendefinert samtykkepolicy er i bruk; han må vurderast manuelt.", "A custom consent policy is in use; it needs a manual review."),
        ["m365-007.pass"] = ("Siste vellykkede pålogging for {days} dager siden.", "Siste vellukka pålogging for {days} dagar sidan.", "Last successful sign-in {days} days ago."),
        ["m365-007.pass.new"] = ("Kontoen ble opprettet for {days} dager siden og har ikke logget på ennå.", "Kontoen vart oppretta for {days} dagar sidan og har ikkje logga på enno.", "The account was created {days} days ago and has not signed in yet."),
        ["m365-007.fail.inactive"] = ("Siste vellykkede pålogging for {days} dager siden, grensen er {limit} dager.", "Siste vellukka pålogging for {days} dagar sidan, grensa er {limit} dagar.", "Last successful sign-in {days} days ago; the limit is {limit} days."),
        ["m365-007.fail.never"] = ("Ingen vellykket pålogging siden desember 2023, kontoen ble opprettet for {days} dager siden.", "Inga vellukka pålogging sidan desember 2023, kontoen vart oppretta for {days} dagar sidan.", "No successful sign-in since December 2023; the account was created {days} days ago."),
        ["m365-007.fail.legacy"] = ("Ingen vellykket pålogging siden desember 2023, og kontoen ble opprettet før juni 2018.", "Inga vellukka pålogging sidan desember 2023, og kontoen vart oppretta før juni 2018.", "No successful sign-in since December 2023, and the account was created before June 2018."),
        ["m365-007.not_applicable.disabled"] = ("Kontoen er deaktivert.", "Kontoen er deaktivert.", "The account is disabled."),
        ["m365-007.not_applicable.guest"] = ("Gjestekontoer vurderes ikke.", "Gjestekontoar blir ikkje vurderte.", "Guest accounts are not assessed."),
        ["m365-007.not_applicable.excluded"] = ("Kontoen er unntatt i policyen (nødtilgang eller tjenestekonto).", "Kontoen er unnateken i policyen (naudtilgang eller tenestekonto).", "The account is excluded by policy (emergency access or service account)."),
        ["m365-007.not_applicable.sync_account"] = ("Synkroniseringskontoen til Entra Connect vurderes ikke.", "Synkroniseringskontoen til Entra Connect blir ikkje vurdert.", "The Entra Connect synchronization account is not assessed."),
    };

    static Texts()
    {
        foreach (var (key, value) in AssuranceTexts.Titles) Titles[key] = value;
        foreach (var (key, value) in AssuranceTexts.Recommendations) Recommendations[key] = value;
        foreach (var (key, value) in AssuranceTexts.Explanations) Explanations[key] = value;
        foreach (var (key, value) in SecurityExpansionTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in SecurityExpansionTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in SecurityExpansionTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in ExtendedWindowsTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in ExtendedWindowsTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in ExtendedWindowsTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in MacTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in MacTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in MacTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in DeviceHealthTexts.Titles) Titles[key] = value;
        foreach (var (key, value) in DeviceHealthTexts.Recommendations) Recommendations[key] = value;
        foreach (var (key, value) in DeviceHealthTexts.Explanations) Explanations[key] = value;
        foreach (var (key, value) in LinuxTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in LinuxTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in LinuxTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in MfaExpansionTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in PilotExpansionTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in PilotExpansionTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in PilotExpansionTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in DomainTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in DomainTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in DomainTexts.Explanations) { Explanations[key] = value; }
        foreach (var (key, value) in ServiceTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in ServiceTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in ServiceTexts.Explanations) { Explanations[key] = value; }
        // The texts of the Windows and server rules (P2) sit beside the Microsoft 365 ones.
        foreach (var (key, value) in WindowsTexts.Titles) { Titles[key] = value; }
        foreach (var (key, value) in WindowsTexts.Recommendations) { Recommendations[key] = value; }
        foreach (var (key, value) in WindowsTexts.Explanations) { Explanations[key] = value; }
    }

    /// <summary>Readable values of enum arguments in explanations ("{name}.{value}"); other values are shown as stored.</summary>
    private static readonly Dictionary<string, (string Nb, string Nn, string En)> ArgumentValues = new(StringComparer.Ordinal)
    {
        ["joinType.entra_joined"] = ("koblet til Entra ID", "kopla til Entra ID", "joined to Entra ID"),
        ["joinType.hybrid_joined"] = ("hybrid: domene og Entra ID", "hybrid: domene og Entra ID", "hybrid: domain and Entra ID"),
        ["joinType.domain_joined"] = ("bare koblet til lokalt domene", "berre kopla til lokalt domene", "joined to a local domain only"),
        ["joinType.not_joined"] = ("ikke koblet til domene eller Entra ID", "ikkje kopla til domene eller Entra ID", "not joined to a domain or Entra ID"),
    };

    public static string Title(string checkId, string language) => Pick(Titles, checkId, language) ?? checkId;

    public static string Recommendation(string checkId, string language) => Pick(Recommendations, checkId, language) ?? "";

    /// <summary>Explanation from the basis snapshot: key and arguments; unknown keys fall back to the key itself.</summary>
    public static string Explanation(string basisSnapshot, string language)
    {
        using var document = JsonDocument.Parse(basisSnapshot);
        var root = document.RootElement;
        var key = root.TryGetProperty("explanation", out var k) ? k.GetString() ?? "" : "";
        var text = Pick(Explanations, key, language) ?? key;
        if (root.TryGetProperty("arguments", out var args) && args.ValueKind == JsonValueKind.Object)
        {
            foreach (var argument in args.EnumerateObject())
            {
                var value = argument.Value.GetString();
                text = text.Replace("{" + argument.Name + "}", Pick(ArgumentValues, argument.Name + "." + value, language) ?? value, StringComparison.Ordinal);
            }
        }
        return text.Length > 2000 ? text[..2000] : text;
    }

    /// <summary>Information-only reports must not turn discarded policy outcomes into pass/fail claims.</summary>
    public static string InformationalExplanation(string basisSnapshot, string language)
    {
        using var document = JsonDocument.Parse(basisSnapshot);
        var root = document.RootElement;
        var key = root.TryGetProperty("explanation", out var value) ? value.GetString() : null;
        if (key?.StartsWith("health.", StringComparison.Ordinal) == true) return Pick(Explanations, "common.informational_source", language)!;
        if (key == "common.unavailable.partial_data")
            return Pick(Explanations, "common.informational_partial", language)!;
        if (key is "pilot.lock.disabled" or "pilot.lock.delay" or "pilot.lock.configured")
            return Pick(Explanations, "common.informational_screen_lock", language)!;
        if (key is "service.pass" or "service.certificate_trust" or "service.certificate_hostname" or "service.certificate_expiry"
            or "service.legacy_tls" or "service.modern_tls_missing" or "service.weak_ciphers" or "service.weak_algorithms" or "service.exposure")
            return Pick(Explanations, "common.informational_source", language)!;
        if (key is "cloud.pass" or "cloud.fail" or "assurance.pass" or "assurance.fail" or "mac.pass" or "linux.pass")
            return Pick(Explanations, "common.informational_source", language)!;
        return Explanation(basisSnapshot, language);
    }

    public static bool HasAllLanguages(string key) => Explanations.ContainsKey(key);

    /// <summary>Title and recommendation exist in the language (a report without them fails with translation_missing).</summary>
    public static bool HasCheckTexts(string checkId, string language) =>
        !string.IsNullOrWhiteSpace(Pick(Titles, checkId, language)) && !string.IsNullOrWhiteSpace(Pick(Recommendations, checkId, language));

    public static IEnumerable<string> ExplanationKeys => Explanations.Keys;

    private static string? Pick(Dictionary<string, (string Nb, string Nn, string En)> table, string key, string language) =>
        table.TryGetValue(key, out var text) ? language switch { "nn" => text.Nn, "en" => text.En, _ => text.Nb } : null;
}
