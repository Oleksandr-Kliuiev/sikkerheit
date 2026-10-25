namespace Sikkerheit.Host.Assessment;

internal static class ExtendedWindowsTexts
{
    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Titles = new()
    {
        ["WIN-012"] = ("TPM 2.0 er ikke aktiv", "TPM 2.0 er ikkje aktiv", "TPM 2.0 is not active"),
        ["WIN-013"] = ("RDP krever ikke nettverksautentisering", "RDP krev ikkje nettverksautentisering", "RDP does not require Network Level Authentication"),
        ["WIN-014"] = ("SMBv1-server er aktivert", "SMBv1-tenar er aktivert", "SMBv1 server is enabled"),
    };

    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Recommendations = new()
    {
        ["WIN-012"] = ("Kontroller TPM 2.0 og fastvareinnstillingene. Ikke tøm TPM; vurder BitLocker-gjenoppretting før endringer.",
            "Kontroller TPM 2.0 og fastvareinnstillingane. Ikkje tøm TPM; vurder BitLocker-gjenoppretting før endringar.",
            "Review TPM 2.0 and firmware settings. Do not clear the TPM; review BitLocker recovery before changes."),
        ["WIN-013"] = ("Krev NLA for RDP, eller slå av RDP hvis det ikke brukes.",
            "Krev NLA for RDP, eller slå av RDP dersom det ikkje er i bruk.",
            "Require NLA for RDP, or disable RDP when it is unused."),
        ["WIN-014"] = ("Kartlegg eldre avhengigheter og slå av SMBv1-serverprotokollen.",
            "Kartlegg eldre avhengigheiter og slå av SMBv1-tenarprotokollen.",
            "Review legacy dependencies and disable the SMBv1 server protocol."),
    };

    public static readonly Dictionary<string, (string Nb, string Nn, string En)> Explanations = new()
    {
        ["win-012.pass"] = ("TPM 2.0 er aktivert og aktiv.", "TPM 2.0 er aktivert og aktiv.", "TPM 2.0 is enabled and activated."),
        ["win-012.fail.absent"] = ("TPM-leverandøren rapporterer ingen TPM.", "TPM-leverandøren rapporterer ingen TPM.", "The TPM provider reports no TPM."),
        ["win-012.fail.state"] = ("TPM er deaktivert, inaktiv eller versjon 1.2.", "TPM er deaktivert, inaktiv eller versjon 1.2.", "The TPM is disabled, inactive or version 1.2."),
        ["win-012.unknown"] = ("TPM-status eller versjon er ukjent.", "TPM-status eller versjon er ukjend.", "The TPM state or version is unknown."),
        ["win-013.pass.disabled"] = ("RDP-tilkoblinger er deaktivert i systemkonfigurasjonen.", "RDP-tilkoplingar er deaktiverte i systemkonfigurasjonen.", "RDP connections are disabled in the system configuration."),
        ["win-013.pass.nla"] = ("RDP-Tcp krever NLA.", "RDP-Tcp krev NLA.", "RDP-Tcp requires NLA."),
        ["win-013.fail"] = ("RDP er aktivert uten påkrevd NLA på RDP-Tcp.", "RDP er aktivert utan påkravd NLA på RDP-Tcp.", "RDP is enabled without required NLA on RDP-Tcp."),
        ["win-013.unknown"] = ("RDP er aktivert, men NLA-status kunne ikke bekreftes.", "RDP er aktivert, men NLA-status kunne ikkje stadfestast.", "RDP is enabled, but the NLA setting could not be confirmed."),
        ["win-014.pass"] = ("SMBv1-serverprotokollen er deaktivert.", "SMBv1-tenarprotokollen er deaktivert.", "The SMBv1 server protocol is disabled."),
        ["win-014.fail"] = ("SMBv1-serverprotokollen er aktivert.", "SMBv1-tenarprotokollen er aktivert.", "The SMBv1 server protocol is enabled."),
    };
}
