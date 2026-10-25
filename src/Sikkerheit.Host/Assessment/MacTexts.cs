namespace Sikkerheit.Host.Assessment;

/// <summary>macOS result text, separate from Windows remediation. Draft translations for owner review.</summary>
internal static class MacTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["MAC-001"] = ("Lite ledig plass på Mac", "Lite ledig plass på Mac", "Low disk space on Mac"),
        ["MAC-002"] = ("FileVault er ikke slått på", "FileVault er ikkje slått på", "FileVault is disabled"),
        ["MAC-003"] = ("Mac-brannmuren er ikke aktiv", "Mac-brannmuren er ikkje aktiv", "Mac firewall is disabled"),
        ["MAC-004"] = ("Gatekeeper er ikke aktiv", "Gatekeeper er ikkje aktiv", "Gatekeeper is disabled"),
        ["MAC-005"] = ("System Integrity Protection er ikke aktiv", "System Integrity Protection er ikkje aktiv", "System Integrity Protection is disabled"),
        ["MAC-006"] = ("Oppdateringsinnstillinger på Mac", "Oppdateringsinnstillingar på Mac", "Mac update settings"),
        ["MAC-007"] = ("Direkte lokale administratorer på Mac", "Direkte lokale administratorar på Mac", "Direct local administrators on Mac"),
        ["MAC-008"] = ("macOS og arkitektur", "macOS og arkitektur", "macOS and architecture"),
    };

    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["MAC-001"] = ("Frigjør plass på oppstartsdisken.", "Frigjer plass på oppstartsdisken.", "Free space on the startup disk."),
        ["MAC-002"] = ("Slå på FileVault og oppbevar gjenopprettingsnøkkelen sikkert utenfor Sikkerheit.", "Slå på FileVault og oppbevar gjenopprettingsnøkkelen trygt utanfor Sikkerheit.", "Enable FileVault and escrow its recovery key securely outside Sikkerheit."),
        ["MAC-003"] = ("Kontroller og slå på macOS-brannmuren etter godkjenning.", "Kontroller og slå på macOS-brannmuren etter godkjenning.", "Review and enable the macOS firewall after approval."),
        ["MAC-004"] = ("Gjenopprett Gatekeeper gjennom godkjent administrasjon.", "Gjenopprett Gatekeeper gjennom godkjend administrasjon.", "Restore Gatekeeper through approved device management."),
        ["MAC-005"] = ("Undersøk hvorfor SIP er deaktivert før endringer i Recovery.", "Undersøk kvifor SIP er deaktivert før endringar i Recovery.", "Investigate why SIP is disabled before changes in Recovery."),
        ["MAC-006"] = ("Kontroller oppdateringspolicy i MDM; dette bekrefter ikke installerte sikkerhetsoppdateringer.", "Kontroller oppdateringspolicy i MDM; dette stadfestar ikkje installerte tryggingsoppdateringar.", "Review the MDM update policy; this does not confirm installed security updates."),
        ["MAC-007"] = ("Kontroller direkte medlemskap og delegerte grupper separat.", "Kontroller direkte medlemskap og delegerte grupper separat.", "Review direct membership and delegated groups separately."),
        ["MAC-008"] = ("Kontroller OS-versjon mot selskapets macOS-policy.", "Kontroller OS-versjon mot verksemda sin macOS-policy.", "Review the OS version against the organization's macOS policy."),
    };

    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["mac.pass"] = ("Den innsamlede verdien oppfyller policyen.", "Den innsamla verdien oppfyller policyen.", "The collected value meets the policy."),
        ["mac.disabled"] = ("Beskyttelsen er rapportert deaktivert.", "Vernet er rapportert deaktivert.", "The protection is reported disabled."),
        ["mac.disk.warning"] = ("Ledig plass er under varselgrensen.", "Ledig plass er under varselgrensa.", "Free space is below the warning threshold."),
        ["mac.disk.critical"] = ("Ledig plass er under den kritiske grensen.", "Ledig plass er under den kritiske grensa.", "Free space is below the critical threshold."),
        ["mac.inventory"] = ("Informasjon er samlet inn; sikkerhetsstatus er ikke vurdert.", "Informasjon er samla inn; tryggingsstatus er ikkje vurdert.", "Information was collected; security status was not assessed."),
    };
}
