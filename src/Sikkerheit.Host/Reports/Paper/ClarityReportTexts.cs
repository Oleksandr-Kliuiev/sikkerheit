namespace Sikkerheit.Host.Reports;

/// <summary>New text and versioned replacements for v18. Earlier reports retain the words of their original version.</summary>
internal static class ClarityReportTexts
{
    internal static readonly Dictionary<string, (string Nb, string Nn, string En)> Labels = new(StringComparer.Ordinal)
    {
        ["read.unconfirmed"] = (
            "Av de åpne avvikene mangler {n} fersk bekreftelse. {critical} av disse er kritiske. De må sjekkes på nytt.",
            "Av dei opne avvika manglar {n} fersk stadfesting. {critical} av desse er kritiske. Dei må sjekkast på nytt.",
            "Of the open issues, {n} need a fresh check, including {critical} critical issues."),
        ["read.returned"] = (
            "Antall ulike avvik som kom tilbake i perioden er {n}. Hvert avvik telles én gang selv om det kom tilbake flere ganger.",
            "Talet på ulike avvik som kom tilbake i perioden er {n}. Kvart avvik blir telt éin gong sjølv om det kom tilbake fleire gonger.",
            "Distinct issues that returned during the period total {n}. Each counts once even if it returned several times."),
        ["read.recheck"] = (
            "{n} av {total} må sjekkes på nytt.",
            "{n} av {total} må sjekkast på nytt.",
            "{n} of {total} need a fresh check."),
        ["read.lastConfirmed"] = (
            "Sist bekreftet {date}.",
            "Sist stadfesta {date}.",
            "Last confirmed on {date}."),
        ["read.unverified"] = ("Må sjekkes på nytt", "Må sjekkast på nytt", "Needs a fresh check"),
        ["read.confirmedDate"] = ("Sist bekreftet", "Sist stadfesta", "Last confirmed"),
        ["read.freshFailure"] = ("Fersk bekreftelse", "Fersk stadfesting", "Recently confirmed"),
        ["read.final"] = (
            "Vi teller et avvik som løst én gang når en ny kontroll bekrefter det og avviket fortsatt er lukket ved periodens slutt.",
            "Vi tel eit avvik som løyst éin gong når ein ny kontroll stadfestar det og avviket framleis er lukka ved slutten av perioden.",
            "A fix counts once when a new check confirms it and the issue remains closed at the end of the period."),
        ["read.open"] = (
            "Åpent ved periodens slutt – {critical} og {warning}.",
            "Ope ved slutten av perioden – {critical} og {warning}.",
            "Open at the end of the period – {critical} and {warning}."),
        ["read.noOpen"] = (
            "Ingen åpne avvik ved periodens slutt.",
            "Ingen opne avvik ved slutten av perioden.",
            "No issues were open at the end of the period."),
        ["read.noAnswer"] = (
            "Vi har ingen ferske resultater som kan bekrefte sikkerhetstilstanden.",
            "Vi har ingen ferske resultat som kan stadfeste tryggleikstilstanden.",
            "There are no recent results to confirm the current state."),
        ["read.decisions"] = (
            "Tallene inkluderer avvik med akseptert risiko eller andre registrerte beslutninger.",
            "Tala omfattar avvik med akseptert risiko eller andre registrerte avgjerder.",
            "The totals include issues with accepted risk or other recorded decisions."),
        ["read.extended"] = (
            "Endrede kontroller avdekket ytterligere {n}.",
            "Endra kontrollar avdekte ytterlegare {n}.",
            "Changes to the checks revealed a further {n}."),
        ["read.noChange"] = (
            "Ingen nye eller lukkede avvik denne uken.",
            "Ingen nye eller lukka avvik denne veka.",
            "No issues were opened or closed this week."),
        ["read.gapWeek"] = (
            "Noen svar mangler. Se «Manglende data og sikkerhetskopier».",
            "Nokre svar manglar. Sjå «Manglande data og tryggingskopiar».",
            "Some results are missing. See “Missing data and backups”."),
        ["read.gapMonth"] = (
            "Noen svar mangler. Detaljer står under «Hva vi sjekker».",
            "Nokre svar manglar. Detaljar står under «Kva vi sjekkar».",
            "Some results are missing. See “What we check” for the affected checks."),
        ["read.mfa"] = (
            "MFA betyr ekstra bekreftelse ved pålogging. En registrert metode viser ikke om den kreves ved hver pålogging.",
            "MFA tyder ekstra stadfesting ved innlogging. Ein registrert metode viser ikkje om han er påkravd ved kvar innlogging.",
            "MFA means using another way to confirm your identity at sign-in. Registering a method does not show whether it is required at sign-in."),
        ["read.changes"] = (
            "En PC eller konto kan ha flere avvik. Et avvik som ble funnet og rettet samme uke, telles både som nytt og lukket.",
            "Ein PC eller konto kan ha fleire avvik. Eit avvik som vart funne og retta same veke, tel både som nytt og lukka.",
            "One PC or account may have several issues. An issue found and fixed in the same week counts as both new and closed."),
        ["read.fixed"] = (
            "Bekreftet rettet",
            "Stadfesta retta",
            "Confirmed fixes"),
        ["read.auto"] = (
            "Av disse ble {n} løst automatisk",
            "Av desse vart {n} løyste automatisk",
            "Includes {n} resolved automatically"),
        ["read.verified"] = (
            "Bekreftet ved ny kontroll",
            "Stadfesta ved ny kontroll",
            "Confirmed by a new check"),
        ["read.included"] = (
            "Herav {n} fra endrede kontroller",
            "Av desse kom {n} frå endra kontrollar",
            "Includes {n} from changes to the checks"),
        ["read.guide"] = (
            "Kritiske avvik bør tas først. En advarsel bør også følges opp. En PC eller konto kan ha flere avvik.",
            "Kritiske avvik bør takast først. Ei åtvaring bør òg følgjast opp. Ein PC eller konto kan ha fleire avvik.",
            "Address critical issues first, then warnings. Each issue concerns one check on a device, account or other item. One PC can have several issues."),
        ["read.window@20"] = (
            "Vi teller PC-er som sendte en full skanning de siste {window} før månedsslutt. En full skanning kan også vise avvik.",
            "Vi tel PC-ar som sende ei full skanning dei siste {window} før månadsslutt. Ei full skanning kan òg vise avvik.",
            "We count PCs that sent a full scan in the last {window} of the month. A full scan can still reveal issues."),
        ["paper.m.fig.pcs@20"] = ("PC-er med fersk full skanning", "PC-ar med fersk full skanning", "PCs with a recent full scan"),
        ["paper.src.pcs@20"] = (
            "{fresh} av {total} sendte en full skanning de siste {window}.",
            "{fresh} av {total} sende ei full skanning dei siste {window}.",
            "{fresh} of {total} sent a full scan in the last {window}."),
        ["paper.src.pcs.missing@20"] = (
            "Vi mangler en fersk full skanning fra {names}.",
            "Vi manglar ei fersk full skanning frå {names}.",
            "We have no recent full scan from {names}."),
        ["read.full.missing"] = ("Full skanning mangler for {names}", "Full skanning manglar for {names}", "Full scan missing for {names}"),
        ["read.partial"] = (
            "Vi fikk bare noen av kontrollene fra {names}. Be IT sjekke agentversjonen og starte en ny skanning.",
            "Vi fekk berre nokre av kontrollane frå {names}. Be IT sjekke agentversjonen og starte ei ny skanning.",
            "We received only some check results from {names}. Ask IT to check the agent version and run a new scan."),
        ["read.partial.title"] = ("{name} sendte en delvis skanning", "{name} sende ei delvis skanning", "{name} sent a partial scan"),
        ["read.partial.detail"] = (
            "Vi fikk svar på noen av kontrollene {date}. De andre kontrollene må kjøres på nytt.",
            "Vi fekk svar på nokre av kontrollane {date}. Dei andre kontrollane må køyrast på nytt.",
            "We received some results on {date}. The remaining checks need to run again."),
        ["read.partial.last"] = (
            "{name} sendte en delvis skanning {date}", "{name} sende ei delvis skanning {date}", "{name} sent a partial scan on {date}"),
        ["read.window"] = (
            "Ferske PC-data betyr at agenten sendte data i løpet av de siste {window} før månedsslutt. Hver kontroll kan ha ulikt antall PC-er eller kontoer.",
            "Ferske PC-data tyder at agenten sende data i løpet av dei siste {window} før månadsslutt. Kvar kontroll kan gjelde ulikt mange PC-ar eller kontoar.",
            "PC data counts as recent if the agent reported in the last {window} of the month. Each check may cover a different number of PCs or accounts."),
        ["read.next"] = (
            "Anbefalt tiltak",
            "Tilrådd tiltak",
            "Recommended action"),
        ["read.revisit"] = (
            "Følg den registrerte beslutningen. Vurder avviket på nytt når beslutningen utløper.",
            "Følg den registrerte avgjerda. Vurder avviket på nytt når avgjerda går ut.",
            "Follow the recorded decision. Review the issue again when the decision expires."),
        ["read.resolved"] = (
            "Rettet – {name}",
            "Retta – {name}",
            "Resolved – {name}"),
        ["read.agents"] = (
            "Vi manglet bekreftelse fra agenten på {n} av {total} PC-er i enhetslisten per {date}.",
            "Vi mangla stadfesting frå agenten på {n} av {total} PC-ar i einingslista per {date}.",
            "On {date}, we could not confirm a reporting agent for {n} of {total} PCs in the device list."),
        ["read.sources"] = (
            "Kontroller at datakildene er tilkoblet og be om en ny kontroll.",
            "Kontroller at datakjeldene er tilkopla og be om ein ny kontroll.",
            "Check that the data sources are connected and request a new check."),
        ["read.check.pc"] = (
            "Sjekk at PC-en er på nett og at agenten kjører.",
            "Sjekk at PC-en er på nett og at agenten køyrer.",
            "Check that the PC is online and the agent is running."),
        ["read.check.m365"] = (
            "Be IT sjekke tilkoblingen til Microsoft 365.",
            "Be IT sjekke tilkoplinga til Microsoft 365.",
            "Ask IT to check the Microsoft 365 connection."),
        ["read.check.backup"] = (
            "Be IT bekrefte når siste sikkerhetskopi ble fullført.",
            "Be IT stadfeste når siste tryggingskopi vart fullført.",
            "Ask IT to confirm when the last backup completed."),
        ["paper.v15.open.sub.weekly@18"] = (
            "Én rad per kontroll. Omfang viser hvor mange som hadde avvik ved ukeslutt, av alle kontrollen gjelder. Se vedlegget for detaljer.",
            "Éi rad per kontroll. Omfang viser kor mange som hadde avvik ved vekeslutt, av alle kontrollen gjeld. Sjå vedlegget for detaljar.",
            "One row per check. Scope shows how many of the PCs or accounts covered by the check had an issue at week end. See the appendix for details."),
        ["paper.v15.open.sub.monthly@18"] = (
            "Én rad per kontroll. Omfang viser hvor mange som hadde avvik ved månedsslutt, av alle kontrollen gjelder. Datoen gjelder det eldste åpne avviket i raden.",
            "Éi rad per kontroll. Omfang viser kor mange som hadde avvik ved månadsslutt, av alle kontrollen gjeld. Datoen viser det eldste opne avviket i rada.",
            "One row per check. Scope shows how many of the items covered by that check had an issue at month end. The date is the oldest open issue in the row."),
        ["paper.v15.col.risk@18"] = (
            "Risiko og tiltak",
            "Risiko og tiltak",
            "Risk and action"),
        ["paper.v15.unchecked.title@18"] = (
            "Manglende data og sikkerhetskopier",
            "Manglande data og tryggingskopiar",
            "Missing data and backups"),
        ["paper.v15.unchecked.sub@18"] = (
            "Manglende svar betyr at vi ikke kjenner status. En mislykket sikkerhetskopi er et kjent avvik.",
            "Manglande svar tyder at vi ikkje kjenner status. Ein mislukka tryggingskopi er eit kjent avvik.",
            "A missing result leaves the status unknown. A failed backup is a confirmed issue."),
        ["paper.v15.u.atera.why@18"] = (
            "Vi kunne ikke bekrefte at agenten rapporterte per {date}. Sjekk at PC-ene fortsatt er i bruk og at agenten er tilkoblet. Listen kan også omfatte PC-er med gamle data.",
            "Vi kunne ikkje stadfeste at agenten rapporterte per {date}. Sjekk at PC-ane framleis er i bruk og at agenten er tilkopla. Lista kan òg omfatte PC-ar med gamle data.",
            "We could not confirm that the agent was reporting on {date}. Check that the PCs are still in use and connected. This count can include PCs with old data."),
        ["paper.v15.fig.byChange.sub@18"] = (
            "Kontrollene ble endret {dates}. Disse avvikene kan ha vært der fra før.",
            "Kontrollane vart endra {dates}. Desse avvika kan ha vore der frå før.",
            "Checks changed on {dates}. These issues may have existed before then."),
        ["paper.checks.sub@18"] = (
            "Status for {org} per {date}. «I orden» gjelder bare det vi sjekket. «Delvis kontrollert» betyr at noen svar mangler. Et kjent avvik står åpent til en ny kontroll bekrefter at det er rettet.",
            "Status for {org} per {date}. «I orden» gjeld berre det vi sjekka. «Delvis kontrollert» tyder at nokre svar manglar. Eit kjent avvik står ope til ein ny kontroll stadfestar at det er retta.",
            "Status for {org} on {date}. “In order” applies only to what we checked. “Partly checked” means some results are missing. An issue stays open until a new check confirms the fix."),
        ["read.issue.M365-001"] = (
            "Konto uten registrert MFA-metode",
            "Konto utan registrert MFA-metode",
            "Account without a registered MFA method"),
        ["read.issue.M365-002"] = (
            "Administrator mangler påkrevd MFA-metode",
            "Administrator manglar påkravd MFA-metode",
            "Administrator missing a required MFA method"),
        ["read.issue.M365-003"] = (
            "Krav om MFA er ikke på plass for alle",
            "Krav om MFA er ikkje på plass for alle",
            "MFA is not required for everyone"),
        ["read.issue.SYS-004"] = (
            "PC-er uten bekreftet agentkontakt",
            "PC-ar utan stadfesta agentkontakt",
            "PCs without confirmed agent contact"),
        ["paper.g.risk.M365-001@18"] = (
            "Uten en ekstra bekreftelse kan en som kjenner passordet, få tilgang til kontoen.",
            "Utan ei ekstra stadfesting kan ein som kjenner passordet, få tilgang til kontoen.",
            "Without an extra sign-in check, someone who knows the password may be able to access the account."),
        ["paper.g.risk.WIN-002@18"] = (
            "Hvis PC-en blir borte, kan uvedkommende få tilgang til filer på disken.",
            "Dersom PC-en kjem bort, kan uvedkomande få tilgang til filer på disken.",
            "If the PC is lost, someone else may be able to read files on the drive."),
        ["paper.g.risk.WIN-007@18"] = (
            "Noen oppdateringer trer først i kraft etter omstart.",
            "Nokre oppdateringar trer først i kraft etter omstart.",
            "Some updates take effect only after a restart."),
        ["paper.g.risk.WIN-008@18"] = (
            "Skadevare som startes av brukeren, kan få utvidet tilgang til filer og innstillinger på PC-en.",
            "Skadevare som brukaren startar, kan få utvida tilgang til filer og innstillingar på PC-en.",
            "Malware may gain wider access to files and settings on the PC."),
        ["paper.g.risk.WIN-017@18"] = (
            "Noen av beskyttelsene i Defender kan være slått av.",
            "Nokre av vernetiltaka i Defender kan vere slått av.",
            "Some Defender protections may be turned off."),
        ["paper.g.do.WIN-017@18"] = (
            "Kontroller innstillingene for Defender på {who} og slå på beskyttelsen som mangler.",
            "Kontroller innstillingane for Defender på {who} og slå på vernet som manglar.",
            "Review Defender settings on {who} and enable any missing protections."),
        ["read.action.M365-001"] = (
            "Registrer en godkjent metode for ekstra bekreftelse ved pålogging (MFA).",
            "Registrer ein godkjend metode for ekstra stadfesting ved innlogging (MFA).",
            "Register an approved method for an extra sign-in check (MFA)."),
        ["read.action.M365-002"] = (
            "Kontroller at hver administrator har registrert en godkjent metode for ekstra bekreftelse ved pålogging (MFA).",
            "Kontroller at kvar administrator har registrert ein godkjend metode for ekstra stadfesting ved innlogging (MFA).",
            "Check that each administrator has registered an approved way to confirm their identity at sign-in (MFA)."),
        ["read.action.M365-003"] = (
            "Be IT kontrollere at alle brukere må bekrefte identiteten med en ekstra metode ved pålogging.",
            "Be IT kontrollere at alle brukarar må stadfeste identiteten med ein ekstra metode ved innlogging.",
            "Ask IT to check that everyone must use an additional sign-in method."),
        ["read.action.M365-004"] = (
            "Be IT finne og erstatte eldre påloggingsmetoder før de blokkeres.",
            "Be IT finne og erstatte eldre innloggingsmetodar før dei blir blokkerte.",
            "Ask IT to identify and replace older sign-in methods before blocking them."),
        ["read.action.WIN-002"] = (
            "Be IT kontrollere gjenopprettingsnøkkelen og slå på diskkryptering med BitLocker.",
            "Be IT kontrollere gjenopprettingsnøkkelen og slå på diskkryptering med BitLocker.",
            "Ask IT to verify the recovery key and turn on BitLocker drive encryption."),
        ["read.action.WIN-007"] = (
            "Lagre arbeidet, start PC-en på nytt og kontroller at oppdateringen er fullført.",
            "Lagre arbeidet, start PC-en på nytt og kontroller at oppdateringa er fullført.",
            "Save your work, restart the PC and check that the update finished."),
        ["read.action.WIN-008"] = (
            "Gå gjennom hvem som trenger administratorrettigheter, og fjern unødvendig tilgang.",
            "Gå gjennom kven som treng administratorrettar, og fjern unødvendig tilgang.",
            "Review who needs administrator rights and remove unnecessary access."),
        ["read.action.WIN-016"] = (
            "Oppdater programmene som har en nyere versjon. Kontroller versjonene på nytt.",
            "Oppdater programma som har ein nyare versjon. Kontroller versjonane på nytt.",
            "Update the affected applications and check the installed versions again."),
        ["read.action.WIN-017"] = (
            "Be IT sjekke hvilke innstillinger i Defender som avviker, og slå på beskyttelsen som mangler.",
            "Be IT sjekke kva innstillingar i Defender som avvik, og slå på vernet som manglar.",
            "Ask IT to check which Defender settings differ and enable the missing protections."),
        ["read.action.SYS-002"] = (
            "Avklar med IT om PC-en kan oppgraderes eller må byttes ut.",
            "Avklar med IT om PC-en kan oppgraderast eller må bytast ut.",
            "Ask IT whether to upgrade or replace the PC."),
        ["read.action.SYS-004"] = (
            "Sjekk om PC-ene fortsatt brukes. Be IT kontrollere at agenten er installert og sender data.",
            "Sjekk om PC-ane framleis er i bruk. Be IT kontrollere at agenten er installert og sender data.",
            "Confirm which PCs are still in use. Ask IT to check that the agent is installed and sending data."),
        ["paper.limits.excluded@18"] = (
            "Denne utgaven utelater {names}.",
            "Denne utgåva utelèt {names}.",
            "Sections outside this edition – {names}."),
        ["read.account"] = (
            "1 konto i Microsoft 365",
            "1 konto i Microsoft 365",
            "1 account in Microsoft 365"),
        ["read.warning.one"] = (
            "1 advarsel",
            "1 åtvaring",
            "1 warning"),
        ["read.warning.other"] = (
            "{n} advarsler",
            "{n} åtvaringar",
            "{n} warnings"),
        ["read.critical.one"] = (
            "1 kritisk avvik",
            "1 kritisk avvik",
            "1 critical issue"),
        ["read.critical.other"] = (
            "{n} kritiske avvik",
            "{n} kritiske avvik",
            "{n} critical issues"),
        ["paper.ask.win.question@18"] = (
            "Foretrekker dere oppgradering eller utskifting?",
            "Føretrekkjer de oppgradering eller utskifting?",
            "Would you prefer an upgrade or a replacement?"),
        ["paper.ask.win.rec@18"] = (
            "La IT sjekke om utstyret støtter en nyere Windows-versjon før dere bestemmer dere.",
            "Lat IT sjekke om utstyret støttar ein nyare Windows-versjon før de bestemmer dykk.",
            "Ask IT to check whether the hardware supports a newer version of Windows before you decide."),
        ["paper.ask.win.note@18"] = (
            "En ny kontroll må bekrefte at Windows igjen får sikkerhetsoppdateringer.",
            "Ein ny kontroll må stadfeste at Windows igjen får tryggingsoppdateringar.",
            "A new check needs to confirm that Windows is receiving security updates again."),
        ["paper.g.risk.M365-004@18"] = (
            "Eldre påloggingsmetoder kan gi tilgang uten ekstra bekreftelse.",
            "Eldre innloggingsmetodar kan gi tilgang utan ekstra stadfesting.",
            "Older sign-in methods can allow access without an extra identity check."),
        ["paper.g.do.SYS-002@18"] = (
            "Avklar om {who} kan oppgraderes eller må byttes ut.",
            "Avklar om {who} kan oppgraderast eller må bytast ut.",
            "Decide whether to upgrade or replace {who}."),
        ["paper.g.do.WIN-008@18"] = (
            "Gå gjennom behovet for administratorrettigheter på {who}.",
            "Gå gjennom behovet for administratorrettar på {who}.",
            "Review who needs administrator rights on {who}."),
        ["paper.g.do.WIN-002@18"] = (
            "Be IT sørge for diskkryptering med BitLocker på {who}.",
            "Be IT sørgje for diskkryptering med BitLocker på {who}.",
            "Ask IT to enable BitLocker drive encryption on {who}."),
        ["paper.g.do.WIN-007@18"] = (
            "Lagre arbeidet. Start {who} på nytt.",
            "Lagre arbeidet. Start {who} på nytt.",
            "Save your work and restart {who}."),
        ["read.noAssessment"] = (
            "Sjekk datakildene før dere vurderer sikkerhetstilstanden.",
            "Sjekk datakjeldene før de vurderer tryggleikstilstanden.",
            "Check the data sources before drawing conclusions."),
        ["paper.v15.s.closed.none@18"] = (
            "ingen rettinger ble bekreftet",
            "ingen rettingar vart stadfesta",
            "no fixes were confirmed"),
        ["paper.v15.fig.closed.none@18"] = (
            "Ingen rettinger ble bekreftet i perioden.",
            "Ingen rettingar vart stadfesta i perioden.",
            "No fixes were confirmed during the period."),
        ["paper.v15.closed.sub@18"] = (
            "En ny kontroll må bekrefte at et avvik er rettet. Andre årsaker til lukking står i siste kolonne.",
            "Ein ny kontroll må stadfeste at eit avvik er retta. Andre årsaker til lukking står i siste kolonne.",
            "Only a new check can confirm a fix. The last column explains other reasons for closure."),
        ["paper.v15.p.all@18"] = (
            "alle {n} berørte PC-er",
            "alle {n} aktuelle PC-ar",
            "all {n} affected PCs"),
        ["paper.v15.fig.closed@18"] = (
            "lukket etter ny kontroll",
            "lukka etter ny kontroll",
            "closed after a new check"),
        ["read.again"] = (
            "Fortsatt åpent uten nytt svar fra {names}",
            "Framleis ope utan nytt svar frå {names}",
            "Still open with no recent confirmation from {names}"),
        ["read.missing"] = (
            "Mangler svar fra {names}",
            "Manglar svar frå {names}",
            "No recent result from {names}"),
        ["read.silent"] = (
            "Be IT kontrollere nettforbindelsen og agenten.",
            "Be IT kontrollere nettsambandet og agenten.",
            "Ask IT to check connectivity and the agent."),
        ["read.scope"] = (
            "{pcs} med registrert agent",
            "{pcs} med registrert agent",
            "{pcs} with a registered agent"),
        ["read.inventory"] = (
            "Enhetslisten omfatter {total}, også de uten bekreftet agentkontakt. PC-er med gamle data kan inngå i begge tallene.",
            "Einingslista omfattar {total}, også dei utan stadfesta agentkontakt. PC-ar med gamle data kan vere med i begge tala.",
            "The device list covers {total}, including those without confirmed agent contact. A PC with old data may appear in both counts."),
        ["read.backupAction"] = (
            "Be IT sjekke siste kjøring og bekrefte at en ny sikkerhetskopi lykkes.",
            "Be IT sjekke siste køyring og stadfeste at ein ny tryggingskopi lukkast.",
            "Ask IT to check the last run and confirm a new backup completes successfully."),
        ["paper.reason.puaProtection@18"] = (
            "Blokkering av potensielt uønskede programmer",
            "Blokkering av potensielt uønskte program",
            "Blocking potentially unwanted applications"),
        ["paper.reason.asr@18"] = (
            "Defender-regel for å begrense angrep (ASR)",
            "Defender-regel for å avgrense angrep (ASR)",
            "Defender attack surface reduction rule (ASR)"),
        ["paper.reason.uacEnabled@18"] = (
            "Kontroll av administratorgodkjenning (UAC)",
            "Kontroll av administratorgodkjenning (UAC)",
            "User Account Control (UAC)"),
        ["paper.reason.inactivitySeconds@18"] = (
            "Sekunder før skjermen låses",
            "Sekund før skjermen blir låst",
            "Seconds before the screen locks"),
        ["paper.reason.minimumPasswordLength@18"] = (
            "Minste antall tegn i passordet",
            "Minste tal på teikn i passordet",
            "Minimum number of characters in the password"),
        ["paper.reason.lockoutThreshold@18"] = (
            "Feil påloggingsforsøk før kontoen låses",
            "Feil innloggingsforsøk før kontoen blir låst",
            "Failed sign-ins before account lockout"),
        ["read.sid"] = (
            "Windows-ID for konto eller gruppe (SID) {id}",
            "Windows-ID for konto eller gruppe (SID) {id}",
            "Windows account or group identifier (SID) {id}"),
        ["read.observed"] = (
            "Kontrollert {time}",
            "Kontrollert {time}",
            "Checked on {time}"),
        ["read.reboot"] = (
            "Ventet på omstart siden {time}",
            "Venta på omstart sidan {time}",
            "Waiting for a restart since {time}"),
    };
}
