using Sikkerheit.Host.Assessment;

namespace Sikkerheit.Host.Reports;

internal static class LinuxReportTexts
{
    internal static Dictionary<string, (string Nb, string Nn, string En)> Labels()
    {
        var r = new Dictionary<string, (string Nb, string Nn, string En)> { ["source.linux"] = ("Linux-agent", "Linux-agent", "Linux agent") };
        foreach (var (id, text) in LinuxTexts.Titles) r["information." + id] = text;
        foreach (var (key, nb, nn, en) in new (string, string, string, string)[] {
            ("root_volume_only", "Bare rotvolumet", "Berre rotvolumet", "Root volume only"),
            ("managed_services_only", "Bare UFW/firewalld", "Berre UFW/firewalld", "UFW/firewalld services only"),
            ("global_defaults_only", "Globale standardverdier; unntak er ikke vurdert", "Globale standardverdiar; unntak er ikkje vurderte", "Global defaults; connection exceptions not evaluated"),
            ("direct_sudo_wheel_members", "Direkte medlemmer av sudo/wheel", "Direkte medlemmer av sudo/wheel", "Direct sudo/wheel members"),
            ("service_configuration", "Tjenestekonfigurasjon", "Tenestekonfigurasjon", "Service configuration"),
            ("yes", "Ja", "Ja", "Yes"), ("no", "Nei", "Nei", "No"),
            ("prohibit-password", "Bare nøkkel", "Berre nøkkel", "Keys only"),
            ("forced-commands-only", "Bare tvungne kommandoer", "Berre tvungne kommandoar", "Forced commands only"),
            ("enforcing", "Håndheving", "Handheving", "Enforcing"), ("permissive", "Kun logging", "Berre logging", "Permissive"),
            ("unknown", "Ukjent", "Ukjent", "Unknown"), ("none", "Ingen", "Ingen", "None"),
            ("auto", "Automatisk", "Automatisk", "Automatic"), ("persistent", "Vedvarende", "Varig", "Persistent"),
            ("volatile", "Midlertidig", "Mellombels", "Volatile"), ("luks", "LUKS", "LUKS", "LUKS"),
            ("dm_crypt", "dm-crypt", "dm-crypt", "dm-crypt") }) r["value.linux." + key] = (nb, nn, en);
        foreach (var (key, nb, nn, en) in new (string, string, string, string)[] {
            ("totalBytes", "Total plass", "Total plass", "Total space"), ("freeBytes", "Ledig plass", "Ledig plass", "Free space"),
            ("enabled", "Aktivert", "Aktivert", "Enabled"), ("coverage", "Avgrensning", "Avgrensing", "Scope"),
            ("technology", "Teknologi", "Teknologi", "Technology"), ("ufwEnabled", "UFW aktiv", "UFW aktiv", "UFW enabled"),
            ("firewalldRunning", "firewalld aktiv", "firewalld aktiv", "firewalld running"),
            ("permitRootLogin", "Root-innlogging", "Root-innlogging", "Root login"), ("passwordAuthentication", "Passordinnlogging", "Passordinnlogging", "Password authentication"),
            ("publicKeyAuthentication", "Nøkkelinnlogging", "Nøkkelinnlogging", "Public key authentication"), ("permitEmptyPasswords", "Tomme passord tillatt", "Tomme passord tillatne", "Empty passwords permitted"),
            ("maxAuthenticationTries", "Maksimalt antall forsøk", "Høgste tal forsøk", "Maximum authentication attempts"),
            ("periodicEnabled", "Periodiske oppdateringer", "Periodiske oppdateringar", "Periodic updates"),
            ("updatePackageListsDays", "Pakkelister, intervall dager", "Pakkelister, intervall dagar", "Package list interval, days"),
            ("unattendedUpgradeDays", "Automatisk oppgradering, dager", "Automatisk oppgradering, dagar", "Unattended upgrade interval, days"),
            ("upgradeTimerActive", "Oppgraderingstimer aktiv", "Oppgraderingstimer aktiv", "Upgrade timer active"),
            ("upgradeTimerEnabled", "Oppgraderingstimer aktivert", "Oppgraderingstimer aktivert", "Upgrade timer enabled"),
            ("apparmorEnabled", "AppArmor aktiv", "AppArmor aktiv", "AppArmor enabled"),
            ("apparmorEnforcingProfiles", "AppArmor-profiler med håndheving", "AppArmor-profilar med handheving", "Enforcing AppArmor profiles"),
            ("selinuxMode", "SELinux-modus", "SELinux-modus", "SELinux mode"),
            ("kernelPointerRestriction", "Begrensning av kjernepekere", "Avgrensing av kjernepeikarar", "Kernel pointer restriction"),
            ("dmesgRestricted", "dmesg begrenset", "dmesg avgrensa", "dmesg restricted"), ("ptraceScope", "ptrace-omfang", "ptrace-omfang", "ptrace scope"),
            ("protectedHardlinks", "Beskyttede harde lenker", "Verna harde lenkjer", "Protected hard links"),
            ("protectedSymlinks", "Beskyttede symbolske lenker", "Verna symbolske lenkjer", "Protected symbolic links"),
            ("distributionId", "Distribusjon", "Distribusjon", "Distribution"), ("versionId", "Versjon", "Versjon", "Version"),
            ("kernelRelease", "Kjerne", "Kjerne", "Kernel"), ("architecture", "Arkitektur", "Arkitektur", "Architecture"),
            ("count", "Antall direkte medlemmer", "Tal direkte medlemmer", "Direct member count"),
            ("membershipScope", "Medlemskapsavgrensning", "Medlemskapsavgrensing", "Membership scope"),
            ("sudoGroupPresent", "sudo-gruppe finnes", "sudo-gruppe finst", "sudo group present"), ("wheelGroupPresent", "wheel-gruppe finnes", "wheel-gruppe finst", "wheel group present"),
            ("auditdRunning", "auditd aktiv", "auditd aktiv", "auditd running"), ("journalStorage", "Journallagring", "Journallagring", "Journal storage"),
            ("persistentJournalDirectory", "Vedvarende journalmappe", "Varig journalmappe", "Persistent journal directory") }) r["fact.linux." + key] = (nb, nn, en);
        return r;
    }
}
