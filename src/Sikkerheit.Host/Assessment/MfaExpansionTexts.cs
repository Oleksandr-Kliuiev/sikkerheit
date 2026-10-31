namespace Sikkerheit.Host.Assessment;

internal static class MfaExpansionTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["m365-002.registration.phishing_resistant"] = ("Registrert FIDO2, Windows Hello eller plattformlegitimasjon er observert. Tillatelse og krav ved pålogging er ikke bekreftet.", "Registrert FIDO2, Windows Hello eller plattformlegitimasjon er observert. Løyve og krav ved pålogging er ikkje stadfesta.", "A registered FIDO2, Windows Hello or platform credential was observed. Method authorization and enforcement at sign-in are unconfirmed."),
        ["m365-002.registration.phishing_resistant_missing"] = ("Ingen støttet phishing-resistent metode ble observert blant registrerte metoder. Andre mekanismer og faktisk pålogging må undersøkes.", "Ingen støtta phishing-resistent metode vart observert blant registrerte metodar. Andre mekanismar og faktisk pålogging må undersøkast.", "No supported phishing-resistant method was observed among registered methods. Other mechanisms and actual sign-in require review."),
        ["m365-003.unknown.scope_review"] = ("Aktive MFA-policyer: privilegerte rolleeksklusjoner {excludedRoles}, tomme målgrupper {emptyGroups}, uavklarte grupper {unresolvedGroups}. Undersøk hvem unntakene gjelder og hvordan de er beskyttet. Avklar nødtilgang før policyen endres. Tallene beviser ikke at en bestemt pålogging mangler MFA.", "Aktive MFA-policyar: privilegerte rolleeksklusjonar {excludedRoles}, tomme målgrupper {emptyGroups}, uavklarte grupper {unresolvedGroups}. Undersøk kven unntaka gjeld og korleis dei er verna. Avklar nødtilgang før policyen blir endra. Tala provar ikkje at ei bestemt innlogging manglar MFA.", "Enabled MFA policies: privileged role exclusions {excludedRoles}, empty target groups {emptyGroups}, unresolved groups {unresolvedGroups}. Review who is excluded and how they are protected. Confirm emergency access before changing the policy. These counts do not establish that a particular sign-in lacks MFA."),
    };
}
