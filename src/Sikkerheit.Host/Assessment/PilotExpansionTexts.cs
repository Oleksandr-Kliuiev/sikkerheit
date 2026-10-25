namespace Sikkerheit.Host.Assessment;

internal static class PilotExpansionTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["WIN-024"] = ("Brede brannmurregler for administrasjon", "Breie brannmurreglar for administrasjon", "Broad management firewall rules"),
        ["MAC-009"] = ("Skjermlås på Mac", "Skjermlås på Mac", "Mac screen lock"),
        ["MAC-010"] = ("Kvitteringer for sikkerhetsoppdateringer", "Kvitteringar for tryggingsoppdateringar", "Security update receipts"),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["WIN-024"] = ("Kontroller administrasjonsporter i aktive regler for offentlig profil og avgrens godkjente kilder.", "Kontroller administrasjonsportar i aktive reglar for offentleg profil og avgrens godkjende kjelder.", "Review management ports in active public-profile rules and restrict approved sources."),
        ["MAC-009"] = ("Kontroller skjermlås for konsollbrukeren og bekreft oppførselen i en godkjent test.", "Kontroller skjermlås for konsollbrukaren og stadfest åtferda i ein godkjend test.", "Review the console user's screen lock and verify behavior in an approved test."),
        ["MAC-010"] = ("Sammenlign oppdateringskvitteringer med MDM og Apples oppdateringer; kvitteringen beviser ikke nyeste beskyttelse.", "Samanlikn oppdateringskvitteringar med MDM og Apple sine oppdateringar; kvitteringa provar ikkje nyaste vern.", "Compare update receipts with MDM and Apple updates; a receipt does not establish current protection."),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["pilot.incomplete"] = ("Ufullstendige eller ukjente verdier gir ikke en bekreftet sikker tilstand.", "Ufullstendige eller ukjende verdiar gir ikkje ein stadfesta trygg tilstand.", "Incomplete or unknown values do not establish a safe state."),
        ["pilot.firewall.review"] = ("Aktive tillatelsesregler for offentlig profil har brede nettverksvilkår for administrasjonsporter. Blokkeringsregler, programvilkår og ekstern tilgjengelighet må vurderes separat.", "Aktive løyvereglar for offentleg profil har breie nettverksvilkår for administrasjonsportar. Blokkeringsreglar, programvilkår og ekstern tilgang må vurderast separat.", "Active public-profile allow rules contain broad network conditions for management ports. Block rules, application conditions and external reachability require separate review."),
        ["pilot.firewall.no_candidates"] = ("Ingen brede regelkandidater ble funnet i den kontrollerte offentlige profilen; dette er ikke en nettverksskanning.", "Ingen breie regelkandidatar vart funne i den kontrollerte offentlege profilen; dette er ikkje ei nettverksskanning.", "No broad rule candidates were found for the inspected public profile; this is not a network scan."),
        ["pilot.lock.disabled"] = ("Konsollbrukerens innstillinger krever ikke automatisk skjermlås innen policyens rammer.", "Konsollbrukaren sine innstillingar krev ikkje automatisk skjermlås innanfor policyen sine rammer.", "The console user's settings do not require automatic screen lock within the policy constraints."),
        ["pilot.lock.delay"] = ("Den observerte forsinkelsen overstiger policyens grense.", "Den observerte forseinkinga overstig policyen si grense.", "The observed delay exceeds the policy threshold."),
        ["pilot.lock.configured"] = ("Konsollbrukerens observerte låseinnstillinger oppfyller tidsgrensene; faktisk oppførsel er ikke testet.", "Konsollbrukaren sine observerte låseinnstillingar oppfyller tidsgrensene; faktisk åtferd er ikkje testa.", "The console user's observed lock settings meet the time thresholds; actual behavior was not tested."),
        ["pilot.updates.receipts"] = ("Installerte XProtect-kvitteringer og oppdateringsinnstillinger er samlet inn. Nyeste versjon eller aktiv beskyttelse er ikke bekreftet.", "Installerte XProtect-kvitteringar og oppdateringsinnstillingar er samla inn. Nyaste versjon eller aktivt vern er ikkje stadfesta.", "Installed XProtect receipts and update settings were collected. The latest version and active protection are unconfirmed."),
    };
}
