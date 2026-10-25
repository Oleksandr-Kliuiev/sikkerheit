namespace Sikkerheit.Host.Assessment;

internal static class LinuxTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["LIN-001"] = ("Ledig plass på Linux-rootvolumet", "Ledig plass på Linux-rootvolumet", "Linux root volume free space"),
        ["LIN-002"] = ("Kryptering av Linux-rootvolumet", "Kryptering av Linux-rootvolumet", "Linux root volume encryption"),
        ["LIN-003"] = ("Brannmurtjenester på Linux", "Brannmurtenester på Linux", "Linux firewall management services"),
        ["LIN-004"] = ("Globale SSH-innstillinger", "Globale SSH-innstillingar", "Global SSH defaults"),
        ["LIN-005"] = ("Automatiske Linux-oppdateringer", "Automatiske Linux-oppdateringar", "Linux automatic update configuration"),
        ["LIN-006"] = ("Linux-sikkerhetsmoduler", "Linux-tryggingsmodular", "Linux security modules"),
        ["LIN-007"] = ("Secure Boot på Linux", "Secure Boot på Linux", "Linux Secure Boot"),
        ["LIN-008"] = ("Tidssynkronisering på Linux", "Tidssynkronisering på Linux", "Linux time synchronization"),
        ["LIN-009"] = ("Sikkerhetsinnstillinger i Linux-kjernen", "Tryggingsinnstillingar i Linux-kjernen", "Linux kernel hardening settings"),
        ["LIN-010"] = ("Linux-distribusjon og versjon", "Linux-distribusjon og versjon", "Linux distribution and version"),
        ["LIN-011"] = ("Direkte sudo- og wheel-medlemmer", "Direkte sudo- og wheel-medlemmer", "Direct sudo and wheel members"),
        ["LIN-012"] = ("Lagring av Linux-audit og journal", "Lagring av Linux-audit og journal", "Linux audit and journal persistence"),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["LIN-001"] = ("Frigjør plass på rootvolumet.", "Frigjer plass på rootvolumet.", "Free space on the root volume."),
        ["LIN-002"] = ("Kontroller kryptering og sikker oppbevaring av gjenopprettingsnøkler; bare rootvolumet er dekket.", "Kontroller kryptering og trygg oppbevaring av gjenopprettingsnøklar; berre rootvolumet er dekt.", "Review encryption and recovery-key escrow; coverage is the root volume only."),
        ["LIN-003"] = ("Kontroller også direkte nftables/iptables-regler; tjenestestatus viser ikke alle brannmurregler.", "Kontroller òg direkte nftables/iptables-reglar; tenestestatus viser ikkje alle brannmurreglar.", "Also review direct nftables/iptables rules; manager status does not cover every firewall rule."),
        ["LIN-004"] = ("Kontroller Match-blokker og faktisk tilgang separat.", "Kontroller Match-blokker og faktisk tilgang separat.", "Review Match blocks and effective access separately."),
        ["LIN-005"] = ("Kontroller oppdateringspolicy og faktisk installerte oppdateringer separat.", "Kontroller oppdateringspolicy og faktisk installerte oppdateringar separat.", "Review update policy and installed updates separately."),
        ["LIN-006"] = ("Kontroller relevante profiler og håndhevingsmodus.", "Kontroller relevante profilar og handhevingsmodus.", "Review relevant profiles and enforcement mode."),
        ["LIN-007"] = ("Kontroller UEFI-policy; ikke endre firmware uten godkjenning.", "Kontroller UEFI-policy; ikkje endre firmware utan godkjenning.", "Review UEFI policy; firmware changes require approval."),
        ["LIN-008"] = ("Kontroller tidskilde og synkronisering.", "Kontroller tidskjelde og synkronisering.", "Review the time source and synchronization."),
        ["LIN-009"] = ("Vurder kjerneverdiene mot lokal sikkerhetspolicy.", "Vurder kjerneverdiane mot lokal tryggingspolicy.", "Review kernel settings against local security policy."),
        ["LIN-010"] = ("Kontroller distribusjonens og agentens støttematrise.", "Kontroller støttematrisa til distribusjonen og agenten.", "Review distribution and agent support matrices."),
        ["LIN-011"] = ("Kontroller sudoers og delegerte rettigheter separat; bare direkte gruppemedlemmer telles.", "Kontroller sudoers og delegerte rettar separat; berre direkte gruppemedlemmer vert talde.", "Review sudoers and delegated rights separately; only direct group members are counted."),
        ["LIN-012"] = ("Kontroller lagringstid og ekstern sikring; konfigurasjonen beviser ikke at logger er komplette.", "Kontroller lagringstid og ekstern sikring; konfigurasjonen provar ikkje at loggar er komplette.", "Review retention and off-host protection; configuration does not prove log completeness."),
    };
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["linux.pass"] = ("Verdien oppfyller valgt policy.", "Verdien oppfyller vald policy.", "The value meets the selected policy."),
        ["linux.disabled"] = ("Funksjonen er ikke aktiv.", "Funksjonen er ikkje aktiv.", "The feature is not enabled."),
        ["linux.inventory"] = ("Informasjon fra Linux-kilder med angitt avgrensning.", "Informasjon frå Linux-kjelder med oppgjeven avgrensing.", "Information from Linux sources within the stated scope."),
        ["linux.disk.warning"] = ("Lite ledig plass på rootvolumet.", "Lite ledig plass på rootvolumet.", "Low free space on the root volume."),
        ["linux.disk.critical"] = ("Kritisk lite ledig plass på rootvolumet.", "Kritisk lite ledig plass på rootvolumet.", "Critically low free space on the root volume."),
        ["linux.unavailable.permission_denied"] = ("Linux-kilden nektet lesetilgang.", "Linux-kjelda nekta lesetilgang.", "The Linux source denied read access."),
        ["linux.unavailable.unsupported"] = ("Kilden eller formatet støttes ikke.", "Kjelda eller formatet er ikkje støtta.", "The source or format is unsupported."),
        ["linux.unavailable.collector_timeout"] = ("Linux-lesingen nådde tidsgrensen.", "Linux-lesinga nådde tidsgrensa.", "The Linux read reached its time limit."),
        ["linux.unavailable.temporary_error"] = ("Linux-kilden kunne ikke leses nå.", "Linux-kjelda kunne ikkje lesast no.", "The Linux source could not be read now."),
    };
}
